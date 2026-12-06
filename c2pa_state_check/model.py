import json
from typing import Any, Dict, List, Optional, Tuple

from .rules import BUCKETS, MANIFEST_TYPES, MAX_BYTES

Codes = Dict[str, List[str]]


class InputError(Exception):
    pass


class JsonNumber:
    """Opaque JSON number token preserved without numeric conversion limits."""

    def __init__(self, raw: str) -> None:
        self.raw = raw


class Document:
    def __init__(
        self,
        active: Codes,
        deltas: List[Codes],
        actions: Optional[List[Dict[str, Any]]],
        has_all: bool,
        all_value: Any,
        manifest_type: str = "standard",
        first_actions_assertion: bool = True,
    ) -> None:
        self.active = active
        self.deltas = deltas
        self.actions = actions
        self.has_all = has_all
        self.all_value = all_value
        self.manifest_type = manifest_type
        self.first_actions_assertion = first_actions_assertion


def unique_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("repeated key")
        out[key] = value
    return out


def refuse_constant(name: str) -> Any:
    raise ValueError("not a JSON value")


def parse_json(data: bytes) -> Any:
    if len(data) > MAX_BYTES:
        raise InputError("the file is larger than 1,000,000 bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("the file is not UTF-8")
    if text.strip() == "":
        raise InputError("the file is empty")
    try:
        return json.loads(
            text,
            object_pairs_hook=unique_pairs,
            parse_float=JsonNumber,
            parse_int=JsonNumber,
            parse_constant=refuse_constant,
        )
    except (ValueError, RecursionError):
        raise InputError("the file is not valid JSON with unique keys")


def read_codes(node: Any, path: str) -> Codes:
    """Read the success, informational and failure lists of one object; a missing list is empty."""
    if not isinstance(node, dict):
        raise InputError("%s must be an object" % path)
    out: Codes = {}
    for bucket in BUCKETS:
        items = node.get(bucket, [])
        if not isinstance(items, list):
            raise InputError("%s.%s must be a list" % (path, bucket))
        codes: List[str] = []
        for i, item in enumerate(items):
            if not isinstance(item, dict) or not isinstance(item.get("code"), str):
                raise InputError("%s.%s[%d] must be an object with a string code" % (path, bucket, i))
            codes.append(item["code"])
        out[bucket] = codes
    return out


def build(top: Any) -> Document:
    if not isinstance(top, dict):
        raise InputError("the top level must be a JSON object")
    results = top.get("validationResults")
    if results is None:
        raise InputError("validationResults is missing")
    if not isinstance(results, dict):
        raise InputError("validationResults must be an object")
    if "activeManifest" not in results:
        raise InputError("validationResults.activeManifest is missing")
    active = read_codes(results["activeManifest"], "activeManifest")
    deltas: List[Codes] = []
    items = results.get("ingredientDeltas", [])
    if not isinstance(items, list):
        raise InputError("ingredientDeltas must be a list")
    for i, item in enumerate(items):
        path = "ingredientDeltas[%d]" % i
        if not isinstance(item, dict):
            raise InputError("%s must be an object" % path)
        deltas.append(read_codes(item.get("validationDeltas", {}), path))
    actions: Optional[List[Dict[str, Any]]] = None
    if "actions" in top:
        raw = top["actions"]
        if not isinstance(raw, list):
            raise InputError("actions must be a list")
        actions = []
        for i, item in enumerate(raw):
            if not isinstance(item, dict) or not isinstance(item.get("action"), str):
                raise InputError("actions[%d] must be an object with a string action" % i)
            actions.append(item)
    manifest_type = "standard"
    if "manifestType" in top:
        raw_type = top["manifestType"]
        if not isinstance(raw_type, str) or raw_type not in MANIFEST_TYPES:
            raise InputError("manifestType must be standard or update")
        manifest_type = raw_type
    first_actions_assertion = True
    if "firstActionsAssertion" in top:
        raw_first = top["firstActionsAssertion"]
        if not isinstance(raw_first, bool):
            raise InputError("firstActionsAssertion must be a boolean")
        first_actions_assertion = raw_first
    return Document(
        active,
        deltas,
        actions,
        "allActionsIncluded" in top,
        top.get("allActionsIncluded"),
        manifest_type,
        first_actions_assertion,
    )


def load(data: bytes) -> Document:
    return build(parse_json(data))
