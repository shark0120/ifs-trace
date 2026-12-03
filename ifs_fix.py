"""Prepare a sibling UTF-8 buildfile containing one suggested change."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import sys

from ifs_model import parse_build


def repaired_text(text, line, attribute, library):
    if library:
        if not re.fullmatch(r"/(?:[A-Za-z0-9._+-]+/)*[A-Za-z0-9._+-]+", library) or ".." in library.split("/"):
            raise ValueError("expected a literal absolute library path")
        if library in parse_build(text, "candidate").entries:
            raise ValueError("an entry already declares this target; inspect it before editing")
        # Explicit file type cancels an inherited type; mkifs resolves the host basename.
        return text.rstrip("\r\n") + "\n[type=file] " + library + "=" + library.rsplit("/", 1)[1] + "\n"
    if not attribute or not re.fullmatch(r"(uid=[0-9]+|d?perms=0?[0-7]{3,4})", attribute):
        raise ValueError("expected uid, perms or dperms with a numeric value")
    lines = text.splitlines(keepends=True)
    if not line or not 1 <= line <= len(lines):
        raise ValueError("invalid physical line")
    old = lines[line - 1]
    indent = old[:len(old) - len(old.lstrip())]
    body = old[len(indent):]
    if body.startswith("["):
        group, end, rest = body[1:].partition("]")
        if not end or not rest.strip() or rest.lstrip().startswith("#"):
            raise ValueError("expected a file declaration")
        key = attribute.split("=")[0]
        pattern = rf'(?<!\S){key}=(?:"[^"]*"|\S+)'
        # Only edit simple groups; quoted attribute text can contain lookalike tokens.
        if '"' in group or "'" in group:
            raise ValueError("quoted attribute group requires manual editing")
        group = re.sub(pattern, attribute, group) if re.search(pattern, group) else group + " " + attribute
        lines[line - 1] = indent + "[" + group + "]" + rest
    else:
        lines[line - 1] = indent + "[" + attribute + "] " + body
    return "".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("buildfile", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--line", type=int)
    edits = parser.add_mutually_exclusive_group(required=True)
    edits.add_argument("--attribute")
    edits.add_argument("--library")
    args = parser.parse_args()
    raw = args.buildfile.read_bytes()
    if sha256(raw).hexdigest() != args.sha256:
        raise ValueError("buildfile changed since this report; regenerate the report")
    text = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    result = repaired_text(text, args.line, args.attribute, args.library)
    destination = args.buildfile.with_name(args.buildfile.stem + ".repaired.build")
    with destination.open("x", encoding="utf-8", newline="") as out:
        out.write(result)
    print(f"Review {destination} and rerun IFS Trace before building.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as exc:
        sys.exit(str(exc))
