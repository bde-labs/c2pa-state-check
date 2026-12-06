# c2pa-state-check

Derive C2PA Valid or Trusted state from saved validation status codes.

[![Checks](https://github.com/bde-labs/c2pa-state-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/c2pa-state-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own file
uvx --from git+https://github.com/bde-labs/c2pa-state-check c2pa-state-check path/to/status.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/c2pa-state-check
c2pa-state-check path/to/status.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/c2pa-state-check.git && cd c2pa-state-check
python3 -B -m c2pa_state_check samples/trusted.json
```

The bundled sample exits 0:

```
state: trusted
no findings
note: this reads status codes someone else produced; it does not verify a file and cannot tell whether media is real or AI-made
```

Reads C2PA validation status codes someone else produced and derives the Well-Formed, Valid or Trusted state; it does not verify a file and cannot tell whether media is real or AI-made.

This is an offline checker for a small JSON file of saved C2PA (Content Credentials) validation status codes. It works out whether the credential is Valid or Trusted by the rules in the C2PA Technical Specification 2.5 (October 2026), flags a claimed state the codes do not support, checks that every code is a standard code in the right bucket or a well-formed custom code, and checks one saved list of actions against a few rules of the specification. It reads one file, never downloads anything, handles no signature, hash, certificate, OCSP response, time stamp or trust list, reads no media or JUMBF file and writes no file. The sample files are invented: no real asset, creator, signer or manifest.

Attribution: the standard status code names (118 of them, in `c2pa_state_check/rules.py`) are typed by hand from Appendix D (tables 18 to 20) of the C2PA Technical Specification 2.5, licensed CC BY 4.0, https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html. The tolerated failure rule below follows what the Rust SDK (contentauth/c2pa-rs, file sdk/src/validation_results.rs, read on Dec 1, 2026) does; no code was copied from it.

## Use

    python3 -B -m c2pa_state_check [--claimed trusted|valid|well-formed|invalid] STATUS_JSON
    bash check

Input is one JSON object with this project's own layout, which follows the spec's field names: `validationResults.activeManifest` (an object with the lists `success`, `informational` and `failure`, each a list of objects with a string `code`; a missing list is empty), an optional `validationResults.ingredientDeltas` (a list whose items have a `validationDeltas` object with the same three lists), an optional `actions` list (objects with a string `action` and an optional `digitalSourceType`), an optional `allActionsIncluded`, an optional `manifestType` (`"standard"` or `"update"`, defaulting to `"standard"`), and an optional `firstActionsAssertion` (boolean, defaulting to `true`). Other keys are ignored.

Output: `state: invalid`, `state: valid` or `state: trusted`, then one line per finding `AREA: RULE: DETAIL`, then `findings: N` or `no findings`, then a fixed note line. Exit 0 when there is no finding, 1 when there is at least one, 2 for a usage problem or an input problem (a file that cannot be read, is empty, is over 1,000,000 bytes, is not UTF-8 or not JSON, repeats a key, has NaN, lacks `validationResults` or `validationResults.activeManifest`, or has a list or item of the wrong shape): one stderr line `error: <file>: <reason>` and nothing on stdout. Messages never repeat text from the file, except standard code names.

## The state

- Valid needs `claimSignature.validated` and `claimSignature.insideValidity` in `activeManifest.success`, no `signingCredential.ocsp.revoked` anywhere (any list, active manifest or ingredient delta), and no failure code in `activeManifest.failure` or in any ingredient delta except the tolerated ones: `signingCredential.untrusted` and any code starting with `cawg.x509.` or `cawg.identity.`.
- Trusted needs Valid, `signingCredential.trusted` in `activeManifest.success`, and no failure code at all, tolerated ones included, in the active manifest and in every ingredient delta.
- Anything else is invalid.
- Well-Formed is not output. Clause 13.3.4 makes it a matter of the manifest following the whole specification (assertion types, ingredient rules and more), which status codes alone do not show. A Well-Formed claim is accepted for any derived state except invalid.
- The specification text for Valid does not say "no other failures". The rule above follows the Rust SDK, which tolerates `signingCredential.untrusted` and the CAWG identity codes because it scopes them to one identity assertion. Whether other SDKs derive the same states was not checked.

## Rules

- `bucket`: a standard code in the wrong list is `wrong-bucket`; a code that is not standard and not a custom code is `bad-code`. A custom code is two or more dot separated parts of letters, digits, underscore and hyphen (at most 200 characters) and is allowed in any list.
- `claimed` (`overclaim`, `missing-code`): with `--claimed`, a claim above the derived state is an `overclaim`, and each of `claimSignature.validated`, `claimSignature.insideValidity` (claims valid and trusted) and `signingCredential.trusted` (claim trusted) that is absent from `activeManifest.success` is a `missing-code`.
- `actions`: `first-action` (the first action is not `c2pa.created` or `c2pa.opened`, or the list is empty; per C2PA 2.5 section 16.4.1.2 this applies only to the first actions assertion of a standard manifest, so set `"manifestType": "update"` for an update manifest or `"firstActionsAssertion": false` for a later actions assertion to exempt it), `multiple-origin` (more than one such action), `source-type-missing` (a `c2pa.created` action without a `digitalSourceType` that is an http or https URI; shape only, the value is not checked), `all-actions-missing` (`allActionsIncluded` absent when `actions` is present, or present but not a boolean; the field became required in 2.5 and older files may lack it) and `deprecated-action` (`c2pa.removed`; 2.5 deprecates it in favour of `c2pa.deleted`).

## Open facts and out of scope

Open: whether other SDKs derive states like the Rust SDK; whether the JSON that c2patool or crJSON prints matches this layout (it was not compared); the full `digitalSourceType` vocabulary was not opened. Out of scope: verifying signatures, hashes, certificates, OCSP or time stamps; reading JUMBF or media files; the AI Disclosure assertion; crJSON input; live media.

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/c2pa-state-check/issues) or start a [discussion](https://github.com/bde-labs/c2pa-state-check/discussions). Run `bash check` from the repository root to verify all tests offline.
