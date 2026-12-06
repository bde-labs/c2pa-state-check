from typing import Dict, List, Optional, Tuple

from .model import Codes, Document
from .rules import (ACTION_CREATED, ACTION_OPENED, ACTION_REMOVED, BUCKETS, CODE_INSIDE, CODE_REVOKED, CODE_TRUSTED,
                    CODE_VALIDATED, RANKS, STATE_NAMES, is_custom_code, is_http_uri, is_tolerated, standard_buckets)

Finding = Tuple[str, str, str]

NOTE = "note: this reads status codes someone else produced; it does not verify a file and cannot tell whether media is real or AI-made"


def all_codes(doc: Document) -> List[Tuple[str, str]]:
    """Every code in document order as (path, code); the path is like activeManifest.failure[0]."""
    out: List[Tuple[str, str]] = []
    groups: List[Tuple[str, Codes]] = [("activeManifest", doc.active)]
    groups += [("ingredientDeltas[%d]" % i, d) for i, d in enumerate(doc.deltas)]
    for prefix, codes in groups:
        for bucket in BUCKETS:
            out += [("%s.%s[%d]" % (prefix, bucket, i), code) for i, code in enumerate(codes[bucket])]
    return out


def failures(doc: Document) -> List[str]:
    out = list(doc.active["failure"])
    for delta in doc.deltas:
        out += delta["failure"]
    return out


def derive(doc: Document) -> int:
    """Return the rank of the derived state: 0 invalid, 2 valid, 3 trusted (see rules.RANKS)."""
    success = doc.active["success"]
    if CODE_VALIDATED not in success or CODE_INSIDE not in success:
        return 0
    if any(code == CODE_REVOKED for _, code in all_codes(doc)):
        return 0
    failed = failures(doc)
    if any(not is_tolerated(code) for code in failed):
        return 0
    if CODE_TRUSTED in success and not failed:
        return 3
    return 2


def check_codes(doc: Document) -> List[Finding]:
    out: List[Finding] = []
    for path, code in all_codes(doc):
        bucket = path.split(".")[-1].split("[")[0]
        found = standard_buckets(code)
        if found:
            if bucket not in found:
                out.append((path, "wrong-bucket", "%s is a standard %s code but is listed under %s" % (code, found[0], bucket)))
        elif not is_custom_code(code):
            out.append((path, "bad-code", "the code is not a standard code and does not match the custom code pattern (two or more dot separated parts of letters, digits, underscore and hyphen)"))
    return out


def check_actions(doc: Document) -> List[Finding]:
    out: List[Finding] = []
    if doc.actions is not None:
        actions = doc.actions
        if doc.manifest_type == "standard" and doc.first_actions_assertion:
            if not actions:
                out.append(("actions", "first-action", "the list is empty; the first action must be %s or %s" % (ACTION_CREATED, ACTION_OPENED)))
            elif actions[0]["action"] not in (ACTION_CREATED, ACTION_OPENED):
                out.append(("actions[0]", "first-action", "the first action must be %s or %s" % (ACTION_CREATED, ACTION_OPENED)))
        origins = [a for a in actions if a["action"] in (ACTION_CREATED, ACTION_OPENED)]
        if len(origins) > 1:
            out.append(("actions", "multiple-origin", "%d actions are %s or %s; at most one is allowed" % (len(origins), ACTION_CREATED, ACTION_OPENED)))
        for i, item in enumerate(actions):
            if item["action"] == ACTION_CREATED:
                source = item.get("digitalSourceType")
                if not isinstance(source, str) or not is_http_uri(source):
                    out.append(("actions[%d]" % i, "source-type-missing", "a %s action needs a digitalSourceType that is an http or https URI" % ACTION_CREATED))
            if item["action"] == ACTION_REMOVED:
                out.append(("actions[%d]" % i, "deprecated-action", "%s is deprecated in C2PA 2.5; use c2pa.deleted" % ACTION_REMOVED))
    if (doc.actions is not None and not doc.has_all) or (doc.has_all and not isinstance(doc.all_value, bool)):
        out.append(("allActionsIncluded", "all-actions-missing", "allActionsIncluded must be a boolean; this field became required in C2PA 2.5 and older files may lack it"))
    return out


def check_claim(doc: Document, claimed: Optional[str], derived: int) -> List[Finding]:
    out: List[Finding] = []
    if claimed is None or RANKS[claimed] <= derived:
        return out
    out.append(("claimed", "overclaim", "the claim is %s but the codes support only %s" % (claimed, STATE_NAMES[derived])))
    if RANKS[claimed] >= RANKS["valid"]:
        needed = [CODE_VALIDATED, CODE_INSIDE]
        if claimed == "trusted":
            needed.append(CODE_TRUSTED)
        for code in needed:
            if code not in doc.active["success"]:
                out.append(("claimed", "missing-code", "%s is not in activeManifest.success" % code))
    return out


def evaluate(doc: Document, claimed: Optional[str]) -> Tuple[str, List[Finding]]:
    derived = derive(doc)
    found = check_codes(doc) + check_actions(doc) + check_claim(doc, claimed, derived)
    return STATE_NAMES[derived], found
