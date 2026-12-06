"""Fixed vocabulary and small helpers for the C2PA state check."""
from typing import Dict, List, Tuple

MAX_BYTES = 1000000
MAX_CODE = 200
MAX_URI = 2000

# Standard validation status codes, typed by hand from Appendix D (tables 18 to 20) of the C2PA Technical
# Specification 2.5 (October 2026), licensed CC BY 4.0: https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html
# Attribution: the code names below come from that specification.

SUCCESS: Tuple[str, ...] = (
    "assertion.accessible",
    "assertion.alternativeContentRepresentation.match",
    "assertion.bmffHash.match",
    "assertion.boxesHash.match",
    "assertion.collectionHash.match",
    "assertion.dataHash.match",
    "assertion.hashedURI.match",
    "assertion.linkedResourceIntegrity.match",
    "assertion.multiAssetHash.match",
    "assertion.segmentHash.match",
    "claimSignature.insideValidity",
    "claimSignature.validated",
    "ingredient.claimSignature.validated",
    "ingredient.manifest.validated",
    "signingCredential.ocsp.notRevoked",
    "signingCredential.trusted",
    "timeStamp.trusted",
    "timeStamp.validated",
)

INFORMATIONAL: Tuple[str, ...] = (
    "algorithm.deprecated",
    "assertion.action.ingredientLocationMismatch",
    "assertion.bmffHash.additionalExclusionsPresent",
    "assertion.boxesHash.additionalExclusionsPresent",
    "assertion.dataHash.additionalExclusionsPresent",
    "assertion.linkedResourceIntegrity.formatMismatch",
    "assertion.linkedResourceIntegrity.hashMismatch",
    "assertion.linkedResourceIntegrity.inaccessible",
    "assertion.linkedResourceIntegrity.sizeMismatch",
    "assertion.linkedResourceIntegrity.skipped",
    "assertion.redacted",
    "ingredient.unknownProvenance",
    "signingCredential.ocsp.inaccessible",
    "signingCredential.ocsp.skipped",
    "signingCredential.ocsp.unknown",
    "timeOfSigning.insideValidity",
    "timeOfSigning.outsideValidity",
    "timeStamp.credentialInvalid",
    "timeStamp.malformed",
    "timeStamp.mismatch",
    "timeStamp.outsideValidity",
    "timeStamp.untrusted",
)

FAILURE: Tuple[str, ...] = (
    "algorithm.unsupported",
    "assertion.action.ingredientMismatch",
    "assertion.action.malformed",
    "assertion.action.redacted",
    "assertion.action.redactionMismatch",
    "assertion.action.softBindingMissing",
    "assertion.alternativeContentRepresentation.hashMismatch",
    "assertion.alternativeContentRepresentation.malformed",
    "assertion.alternativeContentRepresentation.missing",
    "assertion.bmffHash.malformed",
    "assertion.bmffHash.mismatch",
    "assertion.boxesHash.malformed",
    "assertion.boxesHash.mismatch",
    "assertion.boxesHash.unknownBox",
    "assertion.cbor.invalid",
    "assertion.collectionHash.incorrectFileCount",
    "assertion.collectionHash.invalidURI",
    "assertion.collectionHash.malformed",
    "assertion.collectionHash.mismatch",
    "assertion.dataHash.malformed",
    "assertion.dataHash.mismatch",
    "assertion.dataHash.redacted",
    "assertion.hardBinding.redacted",
    "assertion.hashedURI.mismatch",
    "assertion.inaccessible",
    "assertion.ingredient.malformed",
    "assertion.json.invalid",
    "assertion.linkedResourceIntegrity.invalidURI",
    "assertion.linkedResourceIntegrity.malformed",
    "assertion.linkedResourceIntegrity.notCreated",
    "assertion.metadata.malformed",
    "assertion.missing",
    "assertion.multiAssetHash.malformed",
    "assertion.multiAssetHash.mismatch",
    "assertion.multiAssetHash.missingPart",
    "assertion.multipleHardBindings",
    "assertion.notRedacted",
    "assertion.outsideManifest",
    "assertion.segmentHash.malformed",
    "assertion.segmentHash.mismatch",
    "assertion.segmentHash.partialCoverage",
    "assertion.segmentHash.predecessorMismatch",
    "assertion.selfRedacted",
    "assertion.timestamp.malformed",
    "assertion.undeclared",
    "claim.actions.missing",
    "claim.cbor.invalid",
    "claim.hardBindings.missing",
    "claim.malformed",
    "claim.missing",
    "claim.multiple",
    "claimSignature.mismatch",
    "claimSignature.missing",
    "claimSignature.outsideValidity",
    "general.error",
    "hashedURI.mismatch",
    "hashedURI.missing",
    "ingredient.claimSignature.mismatch",
    "ingredient.claimSignature.missing",
    "ingredient.manifest.mismatch",
    "ingredient.manifest.missing",
    "livevideo.assertion.invalid",
    "livevideo.continuityMethod.invalid",
    "livevideo.init.invalid",
    "livevideo.manifest.invalid",
    "livevideo.segment.invalid",
    "livevideo.sessionkey.invalid",
    "manifest.appendOnlyText.noSentinel",
    "manifest.compressed.invalid",
    "manifest.inaccessible",
    "manifest.inaccessible.encrypted",
    "manifest.inaccessible.malformed",
    "manifest.multipleParents",
    "manifest.update.invalid",
    "manifest.update.wrongParents",
    "signingCredential.invalid",
    "signingCredential.ocsp.revoked",
    "signingCredential.untrusted",
)

BUCKETS: Tuple[str, ...] = ("success", "informational", "failure")
STANDARD: Dict[str, Tuple[str, ...]] = {"success": SUCCESS, "informational": INFORMATIONAL, "failure": FAILURE}

# Order of the states a claim can name; well-formed is only ever a claim (see the README).
RANKS: Dict[str, int] = {"invalid": 0, "well-formed": 1, "valid": 2, "trusted": 3}
STATE_NAMES: Dict[int, str] = {0: "invalid", 2: "valid", 3: "trusted"}

CODE_VALIDATED = "claimSignature.validated"
CODE_INSIDE = "claimSignature.insideValidity"
CODE_TRUSTED = "signingCredential.trusted"
CODE_UNTRUSTED = "signingCredential.untrusted"
CODE_REVOKED = "signingCredential.ocsp.revoked"
TOLERATED_PREFIXES: Tuple[str, ...] = ("cawg.x509.", "cawg.identity.")

ACTION_CREATED = "c2pa.created"
ACTION_OPENED = "c2pa.opened"
ACTION_REMOVED = "c2pa.removed"
MANIFEST_TYPES: Tuple[str, ...] = ("standard", "update")

NAME_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"


def is_tolerated(code: str) -> bool:
    """Failure codes that do not stop a manifest from being Valid (the Rust SDK rule, see the README)."""
    return code == CODE_UNTRUSTED or code.startswith(TOLERATED_PREFIXES)


def is_custom_code(code: str) -> bool:
    """A custom code is two or more dot separated parts of letters, digits, underscore and hyphen."""
    if len(code) > MAX_CODE:
        return False
    parts = code.split(".")
    if len(parts) < 2:
        return False
    return all(part != "" and all(ch in NAME_CHARS for ch in part) for part in parts)


def standard_buckets(code: str) -> List[str]:
    return [name for name in BUCKETS if code in STANDARD[name]]


def is_http_uri(value: str) -> bool:
    """Shape test only: http:// or https:// followed by a non-empty rest of printable ASCII, no spaces."""
    if len(value) > MAX_URI:
        return False
    for scheme in ("http://", "https://"):
        if value.startswith(scheme):
            rest = value[len(scheme):]
            return rest != "" and rest[0] != "/" and all(33 <= ord(ch) < 127 for ch in rest)
    return False
