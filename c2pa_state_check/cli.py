import sys
from typing import List, Optional, Tuple

from .checks import NOTE, evaluate
from .model import InputError, load
from .rules import MAX_BYTES, RANKS

USAGE = "error: expected [--claimed trusted|valid|well-formed|invalid] STATUS_JSON"


def read(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data: bytes = fh.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read file")
    return data


def parse(argv: List[str]) -> Optional[Tuple[str, Optional[str]]]:
    """Return (path, claimed) or None for a usage problem."""
    path: Optional[str] = None
    claimed: Optional[str] = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--claimed":
            if claimed is not None or i + 1 >= len(argv) or argv[i + 1] not in RANKS:
                return None
            claimed = argv[i + 1]
            i += 2
        elif arg == "" or arg.startswith("--") or path is not None:
            return None
        else:
            path = arg
            i += 1
    if path is None:
        return None
    return (path, claimed)


def main(argv: List[str]) -> int:
    parsed = parse(argv)
    if parsed is None:
        sys.stderr.write(USAGE + chr(10))
        return 2
    path, claimed = parsed
    try:
        doc = load(read(path))
    except InputError as exc:
        sys.stderr.write("error: %s: %s" % (path, exc) + chr(10))
        return 2
    state, found = evaluate(doc, claimed)
    lines = ["state: " + state]
    lines += ["%s: %s: %s" % item for item in found]
    lines.append("findings: %d" % len(found) if found else "no findings")
    lines.append(NOTE)
    sys.stdout.write("".join(x + chr(10) for x in lines))
    return 1 if found else 0


def main_cli() -> int:
    return main(sys.argv[1:])
