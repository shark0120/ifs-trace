"""Check one caller-selected config operand against a partition's declarations."""
from pathlib import Path, PurePosixPath
import re
import shlex

from ifs_model import Finding, Ref, read_text


# Accept whole simple words. Reject substitutions, command chaining, escaping,
# globbing and concatenated quotations rather than approximating shell expansion.
ATOM = r"[\w./,:@%+=-]"
QUOTED_ATOM = r"[\w ./,:@%+=-]"
WORD = rf"(?:{ATOM}+|'{QUOTED_ATOM}*'|\"{QUOTED_ATOM}*\")"
SIMPLE = re.compile(rf"{WORD}(?:[ \t]+{WORD})*(?:[ \t]+\#.*)?")


def canonical(path):
    return path == "/" or (path.startswith("/") and all(
        part not in {"", ".", ".."} for part in path[1:].split("/")))


def partition_uncertainty(path, entries, collisions):
    parts = PurePosixPath(path)
    relevant = [str(part) for part in (parts, *parts.parents)]
    refs = [entry.ref for key in relevant for entry in collisions.get(key, ())]
    if refs:
        return "Multiple declarations affect this path; source precedence is unknown.", refs
    for parent in relevant[1:]:
        if parent in entries and entries[parent].kind == "file":
            return "An ancestor is declared as a regular file.", [entries[parent].ref]
    return "", []


def inspect_config(spec, current, prior, collisions=None):
    filename, number, selector, mount = spec
    source = Path(filename)
    command, sep, flag = selector.rpartition(":")
    if not sep or not re.fullmatch(ATOM+"+", command) or not re.fullmatch(r"--?[\w-]+", flag):
        raise ValueError("--app-config selector must be COMMAND:-x or COMMAND:--option")
    if not canonical(mount) or not re.fullmatch(r"[\w /.@+-]+", mount):
        raise ValueError("--app-config partition mount must be a canonical absolute path")
    lines = read_text(source).splitlines()
    if not number.isascii() or not number.isdecimal() or not 1 <= int(number) <= len(lines):
        raise ValueError(f"--app-config line must exist in {filename}")
    index = int(number) - 1
    ref = Ref(source.as_posix(), index + 1)

    def unknown(reason):
        return Finding("warning", "APP_CONFIG_UNKNOWN", f"{selector} not verified. {reason}", [ref])

    line = lines[index].strip()
    if (index and lines[index-1].rstrip().endswith("\\")) or not SIMPLE.fullmatch(line):
        return unknown("Select a single simple command with literal arguments.")
    words = shlex.split(line, comments=True)
    if words and words[0] == "on":
        # QNX CTI invokes a driver as: on -u UID:GID executable args...
        # Option ownership changes at the executable. Never search across it.
        if (command == "on" or len(words) < 4 or words[1] != "-u"
                or not re.fullmatch(r"[0-9]+:[0-9]+", words[2]) or words[3].startswith("-")):
            return unknown("Select the child of a literal QNX on -u UID:GID command.")
        words = words[3:]
    if not words or words[0] != command:
        return unknown(f"The selected invocation does not identify the requested command {command}.")
    options = words[1:]
    if "--" in options:
        options = options[:options.index("--")]
    if options.count(flag) != 1 or options[-1] == flag:
        return unknown(f"Expected one separate {flag} option followed by a value.")
    operand = options[options.index(flag) + 1]
    if not canonical(operand) or operand == "/" or not operand.startswith(mount.rstrip("/") + "/"):
        return unknown(f"The value must be a literal absolute file path inside {mount}.")
    path = "/" + operand[len(mount):].lstrip("/")
    entry = current.entries.get(path)
    if collisions is not None:
        reason, refs = partition_uncertainty(path, current.entries, collisions)
        if refs:
            result = unknown(reason)
            result.refs.extend(refs)
            return result
    # A partial partition snippet cannot establish where a symlink ultimately lands.
    parts = PurePosixPath(path)
    links = [candidate.ref for part in (parts, *parts.parents)
             if (candidate := current.entries.get(str(part))) and candidate.kind == "link"]
    if links:
        result = unknown(f"{operand} traverses a declared link. Inspect its runtime target.")
        result.refs.extend(links)
        return result
    if entry and entry.kind == "file":
        return Finding("info", "APP_CONFIG_DECLARED", f"{command} {flag} reads {operand}. "
                       f"The candidate declares {path} in the partition mounted at {mount}.", [ref, entry.ref])
    refs = [ref]
    if prior and path in prior.entries:
        refs.append(prior.entries[path].ref)
    if entry:
        refs.append(entry.ref)
    alternatives = [key for key, item in current.entries.items() if item.kind == "file"
                    and PurePosixPath(key).name == PurePosixPath(path).name and key != path]
    msg = f"{command} {flag} reads {operand}. No regular file is declared at {path} in this partition input."
    if alternatives:
        msg += " Same filename declared at " + ", ".join(mount.rstrip("/") + p for p in alternatives) + "."
        refs.extend(current.entries[key].ref for key in alternatives)
    return Finding("error", "APP_CONFIG_MISSING", msg, list(dict.fromkeys(refs)))
