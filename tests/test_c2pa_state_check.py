import contextlib
import io
import json
import os
import unittest
from typing import Any, Dict, List, Optional, Sequence

from c2pa_state_check.checks import NOTE, evaluate
from c2pa_state_check.cli import main
from c2pa_state_check.model import InputError, load
from c2pa_state_check.rules import FAILURE, INFORMATIONAL, STANDARD, SUCCESS, is_custom_code, is_http_uri

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VALIDATED = "claimSignature.validated"
INSIDE = "claimSignature.insideValidity"
TRUSTED = "signingCredential.trusted"
UNTRUSTED = "signingCredential.untrusted"
REVOKED = "signingCredential.ocsp.revoked"
SOURCE = "https://example.com/made-up-source-type"
VALID = [VALIDATED, INSIDE]
FULL = VALID + [TRUSTED]
Doc = Dict[str, Any]


def codes(names: Sequence[str]) -> List[Dict[str, str]]:
    return [{"code": name} for name in names]


def make(success: Sequence[str] = (), failure: Sequence[str] = (), info: Sequence[str] = (), deltas: Optional[List[Doc]] = None, **top: Any) -> Doc:
    active = {"success": codes(success), "informational": codes(info), "failure": codes(failure)}
    results: Doc = {"activeManifest": active}
    if deltas is not None:
        results["ingredientDeltas"] = deltas
    doc: Doc = {"validationResults": results}
    doc.update(top)
    return doc


def delta(success: Sequence[str] = (), failure: Sequence[str] = (), info: Sequence[str] = ()) -> Doc:
    return {"validationDeltas": {"success": codes(success), "informational": codes(info), "failure": codes(failure)}}


def derive(doc: Doc, claimed: Optional[str] = None) -> List[object]:
    state, found = evaluate(load(json.dumps(doc).encode("utf-8")), claimed)
    return [state, [(area, rule) for area, rule, _ in found]]


def state_of(doc: Doc) -> str:
    return str(derive(doc)[0])


def rules_of(doc: Doc, claimed: Optional[str] = None) -> List[object]:
    result = derive(doc, claimed)[1]
    assert isinstance(result, list)
    return result


def messages(doc: Doc, claimed: Optional[str] = None) -> List[str]:
    return [text for _, _, text in evaluate(load(json.dumps(doc).encode("utf-8")), claimed)[1]]


def error_of(data: bytes) -> str:
    try:
        load(data)
    except InputError as exc:
        return str(exc)
    return ""


def run(args: List[str]) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


class C2paStateCheckTests(unittest.TestCase):
    def test_trusted_state(self) -> None:
        self.assertEqual(derive(make(FULL)), ["trusted", []])
        self.assertEqual(state_of(make(FULL + ["assertion.dataHash.match", "com.example.note"], info=["timeStamp.untrusted", "algorithm.deprecated"])), "trusted")

    def test_valid_state_and_tolerated_failures(self) -> None:
        self.assertEqual(state_of(make(VALID)), "valid")
        self.assertEqual(state_of(make(VALID, failure=[UNTRUSTED])), "valid")
        self.assertEqual(state_of(make(VALID, failure=["cawg.x509.test", "cawg.identity.test"])), "valid")
        self.assertEqual(state_of(make(VALID, deltas=[delta(failure=[UNTRUSTED, "cawg.identity.other"])])), "valid")
        self.assertEqual(state_of(make(FULL, failure=[UNTRUSTED])), "valid")
        self.assertEqual(state_of(make(FULL, failure=["cawg.x509.test"])), "valid")

    def test_invalid_state_cases(self) -> None:
        self.assertEqual(state_of(make()), "invalid")
        self.assertEqual(state_of(make([VALIDATED])), "invalid")
        self.assertEqual(state_of(make([INSIDE])), "invalid")
        self.assertEqual(state_of(make(FULL, failure=[REVOKED])), "invalid")
        self.assertEqual(state_of(make(FULL, info=[REVOKED])), "invalid")
        self.assertEqual(state_of(make(FULL, deltas=[delta(success=[REVOKED])])), "invalid")
        self.assertEqual(state_of(make(VALID, failure=["claimSignature.mismatch"])), "invalid")
        self.assertEqual(state_of(make(VALID, failure=["com.example.broken"])), "invalid")
        self.assertEqual(state_of(make(VALID, deltas=[delta(failure=["assertion.hashedURI.mismatch"])])), "invalid")
        self.assertEqual(state_of(make(VALID, failure=["cawg.x509"])), "invalid")
        self.assertEqual(state_of(make(VALID, failure=[UNTRUSTED, "assertion.missing"])), "invalid")
        self.assertEqual(state_of(make(VALID, deltas=[delta(success=[INSIDE]), delta(failure=["manifest.inaccessible"])])), "invalid")

    def test_trusted_needs_no_failures(self) -> None:
        self.assertEqual(state_of(make(FULL, deltas=[delta(failure=["cawg.identity.test"])])), "valid")
        self.assertEqual(state_of(make(VALID, deltas=[delta(success=[TRUSTED])])), "valid")
        self.assertEqual(state_of(make(FULL, deltas=[delta(success=[VALIDATED], info=["timeStamp.untrusted"])])), "trusted")
        self.assertEqual(state_of(make(FULL, deltas=[])), "trusted")

    def test_claimed_all_four_values(self) -> None:
        invalid, valid, trusted = make([VALIDATED]), make(VALID), make(FULL)
        self.assertEqual(rules_of(invalid, "invalid"), [])
        self.assertEqual(rules_of(invalid, "well-formed"), [("claimed", "overclaim")])
        self.assertEqual(rules_of(invalid, "valid"), [("claimed", "overclaim"), ("claimed", "missing-code")])
        self.assertEqual(messages(invalid, "valid")[1], "claimSignature.insideValidity is not in activeManifest.success")
        self.assertEqual(rules_of(invalid, "trusted"), [("claimed", "overclaim"), ("claimed", "missing-code"), ("claimed", "missing-code")])
        self.assertEqual(messages(invalid, "trusted"), ["the claim is trusted but the codes support only invalid", "claimSignature.insideValidity is not in activeManifest.success", "signingCredential.trusted is not in activeManifest.success"])
        for claim in ("invalid", "well-formed", "valid"):
            self.assertEqual(rules_of(valid, claim), [])
        self.assertEqual(rules_of(valid, "trusted"), [("claimed", "overclaim"), ("claimed", "missing-code")])
        self.assertEqual(messages(valid, "trusted")[1], "signingCredential.trusted is not in activeManifest.success")
        for claim in ("invalid", "well-formed", "valid", "trusted"):
            self.assertEqual(rules_of(trusted, claim), [])
        untrusted = make(FULL, failure=[UNTRUSTED])
        self.assertEqual(rules_of(untrusted, "trusted"), [("claimed", "overclaim")])
        self.assertEqual(messages(untrusted, "trusted"), ["the claim is trusted but the codes support only valid"])
        self.assertEqual(rules_of(make(FULL, failure=["assertion.missing"]), "well-formed"), [("claimed", "overclaim")])

    def test_code_buckets(self) -> None:
        self.assertEqual((len(SUCCESS), len(INFORMATIONAL), len(FAILURE)), (18, 22, 78))
        every = list(SUCCESS) + list(INFORMATIONAL) + list(FAILURE)
        self.assertEqual(len(set(every)), 118)
        self.assertEqual(sorted(STANDARD), ["failure", "informational", "success"])
        for code in every:
            self.assertTrue(is_custom_code(code))
        self.assertEqual(rules_of(make(["assertion.dataHash.match"], ["assertion.dataHash.mismatch"], ["timeOfSigning.insideValidity"])), [])
        wrong = make(["assertion.dataHash.mismatch"], [VALIDATED], ["claim.multiple"], deltas=[delta(success=[REVOKED], failure=[TRUSTED], info=[INSIDE])])
        self.assertEqual(rules_of(wrong), [("activeManifest.success[0]", "wrong-bucket"), ("activeManifest.informational[0]", "wrong-bucket"), ("activeManifest.failure[0]", "wrong-bucket"),
                                           ("ingredientDeltas[0].success[0]", "wrong-bucket"), ("ingredientDeltas[0].informational[0]", "wrong-bucket"), ("ingredientDeltas[0].failure[0]", "wrong-bucket")])
        self.assertEqual(messages(wrong)[0], "assertion.dataHash.mismatch is a standard failure code but is listed under success")
        self.assertEqual(messages(wrong)[2], "claimSignature.validated is a standard success code but is listed under failure")
        self.assertEqual(rules_of(make(["com.example.a"], ["a.b-c_d.e1"], ["Vendor.Thing"])), [])
        long_code = "a." + "b" * 199
        bad = ["nodot", "", "a..b", ".a", "a.", "a b.c", "x.y!", "caf" + chr(233) + ".x", long_code]
        found = rules_of(make(bad[:3], bad[3:6], bad[6:]))
        self.assertEqual(len(found), 9)
        self.assertTrue(all(rule == "bad-code" for _, rule in found))
        self.assertEqual(found[0], ("activeManifest.success[0]", "bad-code"))
        self.assertEqual(found[8], ("activeManifest.failure[2]", "bad-code"))
        self.assertTrue(is_custom_code("a." + "b" * 198))
        for text in messages(make(bad[:3], bad[3:6], bad[6:])):
            self.assertNotIn("nodot", text)
            self.assertTrue(all(32 <= ord(ch) < 127 for ch in text))

    def test_actions_rules(self) -> None:
        created = {"action": "c2pa.created", "digitalSourceType": SOURCE}
        opened = {"action": "c2pa.opened"}
        edited = {"action": "c2pa.edited"}
        base = make(FULL)
        def with_actions(actions: List[Doc], **top: Any) -> Doc:
            top.setdefault("allActionsIncluded", True)
            return dict(base, actions=actions, **top)
        self.assertEqual(rules_of(base), [])
        self.assertEqual(rules_of(with_actions([created, edited])), [])
        self.assertEqual(rules_of(with_actions([opened, edited])), [])
        self.assertEqual(rules_of(with_actions([edited, created])), [("actions[0]", "first-action")])
        self.assertEqual(rules_of(with_actions([])), [("actions", "first-action")])
        self.assertEqual(rules_of(with_actions([created, opened])), [("actions", "multiple-origin")])
        self.assertEqual(messages(with_actions([created, opened, created]))[0], "3 actions are c2pa.created or c2pa.opened; at most one is allowed")
        self.assertEqual(rules_of(with_actions([edited, opened, created])), [("actions[0]", "first-action"), ("actions", "multiple-origin")])
        for bad in ({"action": "c2pa.created"}, {"action": "c2pa.created", "digitalSourceType": ""}, {"action": "c2pa.created", "digitalSourceType": 5},
                    {"action": "c2pa.created", "digitalSourceType": "ftp://example.com/x"}, {"action": "c2pa.created", "digitalSourceType": "https://"},
                    {"action": "c2pa.created", "digitalSourceType": "http:///x"}, {"action": "c2pa.created", "digitalSourceType": "https://a b"}):
            self.assertEqual(rules_of(with_actions([bad])), [("actions[0]", "source-type-missing")])
        self.assertTrue(is_http_uri("http://example.com") and is_http_uri(SOURCE) and not is_http_uri("example.com") and not is_http_uri("https://" + "a" * 2000))
        self.assertEqual(rules_of(with_actions([created, {"action": "c2pa.removed"}, edited, {"action": "c2pa.removed"}])), [("actions[1]", "deprecated-action"), ("actions[3]", "deprecated-action")])
        self.assertEqual(messages(with_actions([created, {"action": "c2pa.removed"}]))[0], "c2pa.removed is deprecated in C2PA 2.5; use c2pa.deleted")
        flag = "allActionsIncluded"
        self.assertEqual(rules_of(dict(base, actions=[created])), [(flag, "all-actions-missing")])
        self.assertIn("older files may lack it", messages(dict(base, actions=[created]))[0])
        for value in ("true", 1, None, [True]):
            self.assertEqual(rules_of(with_actions([created], allActionsIncluded=value)), [(flag, "all-actions-missing")])
        self.assertEqual(rules_of(dict(base, allActionsIncluded=0)), [(flag, "all-actions-missing")])
        self.assertEqual(rules_of(dict(base, allActionsIncluded=False)), [])
        self.assertEqual(rules_of(with_actions([created], allActionsIncluded=False)), [])
        # Update manifests and non-first actions assertions are exempt from first-action (C2PA 2.5 §16.4.1.2).
        edited_meta = {"action": "c2pa.edited.metadata"}
        self.assertEqual(rules_of(with_actions([edited_meta], manifestType="update")), [])
        self.assertEqual(rules_of(with_actions([], manifestType="update")), [])
        self.assertEqual(rules_of(with_actions([edited], firstActionsAssertion=False)), [])
        self.assertEqual(rules_of(with_actions([], firstActionsAssertion=False)), [])
        self.assertEqual(rules_of(with_actions([edited], manifestType="standard", firstActionsAssertion=False)), [])
        self.assertEqual(rules_of(with_actions([edited_meta], manifestType="standard", firstActionsAssertion=True)), [("actions[0]", "first-action")])
        self.assertEqual(rules_of(with_actions([edited_meta, {"action": "c2pa.removed"}], manifestType="update")), [("actions[1]", "deprecated-action")])
        self.assertEqual(rules_of(with_actions([created, opened], manifestType="update")), [("actions", "multiple-origin")])
        self.assertEqual(rules_of(dict(base, actions=[edited_meta], manifestType="update")), [(flag, "all-actions-missing")])
        self.assertEqual(rules_of(with_actions([{"action": "c2pa.created"}], firstActionsAssertion=False)), [("actions[0]", "source-type-missing")])

    def test_input_errors_exit_two(self) -> None:
        good = json.dumps(make(FULL)).encode("utf-8")
        cases = [
            (b"", "the file is empty"), (b"  " + bytes([10]), "the file is empty"), (bytes([255, 254, 65]), "the file is not UTF-8"),
            (b"x" * 1000001, "the file is larger than 1,000,000 bytes"),
            (b"{bad", "the file is not valid JSON with unique keys"), (b'{"a": 1, "a": 2}', "the file is not valid JSON with unique keys"),
            (b"NaN", "the file is not valid JSON with unique keys"), (b"[" * 100000, "the file is not valid JSON with unique keys"),
            (b"[1]", "the top level must be a JSON object"), (b"{}", "validationResults is missing"),
            (b'{"validationResults": []}', "validationResults must be an object"), (b'{"validationResults": {}}', "validationResults.activeManifest is missing"),
            (b'{"validationResults": {"activeManifest": []}}', "activeManifest must be an object"),
            (b'{"validationResults": {"activeManifest": {"success": {}}}}', "activeManifest.success must be a list"),
            (b'{"validationResults": {"activeManifest": {"success": [{"code": 1.5}]}}}', "activeManifest.success[0] must be an object with a string code"),
            (b'{"validationResults": {"activeManifest": {"failure": [{}]}}}', "activeManifest.failure[0] must be an object with a string code"),
            (b'{"validationResults": {"activeManifest": {"informational": [{"code": 5}]}}}', "activeManifest.informational[0] must be an object with a string code"),
            (b'{"validationResults": {"activeManifest": {}, "ingredientDeltas": {}}}', "ingredientDeltas must be a list"),
            (b'{"validationResults": {"activeManifest": {}, "ingredientDeltas": [1]}}', "ingredientDeltas[0] must be an object"),
            (b'{"validationResults": {"activeManifest": {}, "ingredientDeltas": [{"validationDeltas": []}]}}', "ingredientDeltas[0] must be an object"),
            (b'{"validationResults": {"activeManifest": {}, "ingredientDeltas": [{"validationDeltas": {"failure": [{"code": 1}]}}]}}', "ingredientDeltas[0].failure[0] must be an object with a string code"),
            (b'{"validationResults": {"activeManifest": {}}, "actions": {}}', "actions must be a list"),
            (b'{"validationResults": {"activeManifest": {}}, "actions": [{"action": 1}]}', "actions[0] must be an object with a string action"),
            (b'{"validationResults": {"activeManifest": {}}, "manifestType": "other"}', "manifestType must be standard or update"),
            (b'{"validationResults": {"activeManifest": {}}, "manifestType": 1}', "manifestType must be standard or update"),
            (b'{"validationResults": {"activeManifest": {}}, "firstActionsAssertion": "false"}', "firstActionsAssertion must be a boolean"),
            (b'{"validationResults": {"activeManifest": {}}, "firstActionsAssertion": 0}', "firstActionsAssertion must be a boolean"),
        ]
        for data, message in cases:
            with self.subTest(message=message):
                self.assertEqual(error_of(data), message)
        self.assertEqual(error_of(good), "")
        self.assertEqual(error_of(b'{"validationResults": {"activeManifest": {}}}'), "")
        self.assertEqual(
            error_of(b'{"validationResults": {"activeManifest": {}}, "extra": 1e9999999999999999999, "bigInt": ' + (b"9" * 5000) + b"}"),
            "",
        )
        self.assertEqual(
            error_of(b'{"validationResults": {"activeManifest": {"success": [{"code": 1e9999999999999999999}]}}}'),
            "activeManifest.success[0] must be an object with a string code",
        )
        self.assertEqual(error_of(b"1e9999999999999999999"), "the top level must be a JSON object")
        code, out, err = run([sample("missing.json")])
        self.assertEqual((code, out, err), (2, "", "error: " + sample("missing.json") + ": cannot read file" + chr(10)))
        code, out, err = run([sample("no_results.json")])
        self.assertEqual((code, out, err), (2, "", "error: " + sample("no_results.json") + ": validationResults is missing" + chr(10)))
        usage = "error: expected [--claimed trusted|valid|well-formed|invalid] STATUS_JSON" + chr(10)
        cases2 = [[], ["a", "b"], [""], ["--bogus"], ["--claimed"], ["--claimed", "bogus", "f"], ["--claimed", "valid", "--claimed", "valid", "f"], ["f", "--claimed"], ["--claimed", "valid"]]
        for args in cases2:
            with self.subTest(args=args):
                self.assertEqual(run(args), [2, "", usage])
        self.assertEqual(run(["--claimed", "valid", sample("trusted.json")])[0], 0)
        self.assertEqual(run([sample("trusted.json"), "--claimed", "trusted"])[0], 0)

    def test_samples_and_output(self) -> None:
        self.assertEqual(run([sample("trusted.json")]), [0, "state: trusted" + chr(10) + "no findings" + chr(10) + NOTE + chr(10), ""])
        self.assertEqual(run([sample("valid_untrusted.json")]), [0, "state: valid" + chr(10) + "no findings" + chr(10) + NOTE + chr(10), ""])
        self.assertEqual(run([sample("broken.json")]), [0, "state: invalid" + chr(10) + "no findings" + chr(10) + NOTE + chr(10), ""])
        code, out, err = run(["--claimed", "trusted", sample("valid_untrusted.json")])
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.split(chr(10)), ["state: valid", "claimed: overclaim: the claim is trusted but the codes support only valid",
                                              "claimed: missing-code: signingCredential.trusted is not in activeManifest.success", "findings: 2", NOTE, ""])
        code, out, err = run([sample("problems.json")])
        self.assertEqual((code, err), (1, ""))
        lines = out.split(chr(10))
        self.assertEqual(lines[0], "state: invalid")
        self.assertEqual(lines[1], "activeManifest.success[2]: wrong-bucket: assertion.dataHash.mismatch is a standard failure code but is listed under success")
        self.assertIn("actions: multiple-origin: 3 actions are c2pa.created or c2pa.opened; at most one is allowed", lines)
        self.assertIn("actions[3]: deprecated-action: c2pa.removed is deprecated in C2PA 2.5; use c2pa.deleted", lines)
        self.assertEqual(lines[-3], "findings: 12")
        self.assertEqual(lines[-2], NOTE)
        self.assertTrue(all(32 <= ord(ch) < 127 for ch in out.replace(chr(10), "")))
        code, out, err = run(["--claimed", "valid", sample("problems.json")])
        self.assertEqual(out.split(chr(10))[-4:], ["claimed: overclaim: the claim is valid but the codes support only invalid", "findings: 13", NOTE, ""])


if __name__ == "__main__":
    unittest.main()
