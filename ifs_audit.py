"""Evidence-based audits for QNX image declarations and captured ELF dynamic tables."""
from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath
import re

from ifs_links import ImagePaths
from ifs_model import Finding, Ref, read_text


def suggestion(label, command, note):
    return {"label": label, "command": command, "note": note}


def ps_quote(value):
    # PowerShell recognizes typographic single quotes as delimiters too.
    return "'" + re.sub("[\u0027\u2018\u2019\u201a\u201b]", lambda m: m[0] * 2, str(value)) + "'"


def repair_action(buildfile, digest, args, note):
    helper = Path(__file__).resolve().with_name("ifs_fix.py").as_posix()
    candidate = buildfile.resolve().as_posix()
    arguments = "--sha256 " + digest + " " + " ".join(ps_quote(s) for s in args)
    command = "python " + ps_quote(helper) + " " + ps_quote(candidate) + " " + arguments
    action = suggestion("Copy repair command", command, note)
    action.update(helper=helper, candidate=candidate, arguments=arguments)
    return action


def permission_changes(previous, current, buildfile, digest):
    findings = []
    for path in sorted(previous.entries.keys() & current.entries.keys()):
        old, new = previous.entries[path], current.entries[path]
        if old.kind != new.kind or new.kind == "link":
            continue
        for attr, a, b, refs in [
            ("uid", old.uid, new.uid, [old.uid_ref, new.uid_ref]),
            ("dperms" if new.kind == "dir" else "perms", old.mode, new.mode, [old.mode_ref, new.mode_ref]),
        ]:
            if a is None or b is None or a == b:
                continue
            if attr == "uid":
                level = "error" if new.mode is not None and new.mode & 0o4000 else "warning"
                code, detail, expected = "UID_CHANGED", f"owner UID {a} to {b}", str(a)
            else:
                gained = b & ~a
                lost_exec = bool(a & 0o111) and not (b & 0o111)
                level = "error" if gained & 0o6002 or lost_exec else "warning"
                code, detail, expected = "MODE_CHANGED", f"mode {a:04o} to {b:04o}", f"{a:04o}"
            refs = list(dict.fromkeys([*refs, new.ref]))
            restore = repair_action(buildfile, digest, ["--line", new.ref.line, "--attribute", attr + "=" + expected],
                                    "PowerShell · writes a new sibling buildfile with the baseline attribute.")
            findings.append(Finding(level, code, f"{path}: declared {detail}.", refs,
                                    restore))
    return findings


@dataclass
class Dynamic:
    needed: list
    soname: str | None
    soname_ref: Ref | None
    complete_ref: Ref | None


def dynamic_tags(path):
    needed = []
    soname = soname_ref = complete = None
    count = 0
    expected_count = None
    extractor = False
    for n, line in enumerate(read_text(path).splitlines(), 1):
        if n == 1 and re.fullmatch(r"# IFS Trace · ELF SHA-256 [0-9a-f]{64}", line):
            extractor = True
        if header := re.search(r"Dynamic section at offset \S+ contains (\d+) entr(?:y|ies):", line):
            expected_count = int(header[1])
        if re.match(r"^\s*0x[0-9a-fA-F]+\s+\([^)]+\)", line):
            count += 1
        tag = re.match(r"^\s*0x[0-9a-fA-F]+\s+\((NEEDED|SONAME|NULL)\)\s*(.*)$", line)
        if not tag:
            continue
        ref = Ref(path.as_posix(), n)
        if complete is not None:
            raise ValueError(f"{path}:{n}: unexpected dynamic tag after NULL")
        if tag[1] == "NULL":
            complete = ref
            continue
        value = re.fullmatch(r"(?:Shared library|Library soname):\s*\[([^\]\r\n]+)\]\s*", tag[2])
        if not value or not re.fullmatch(r"[A-Za-z0-9_.+-]+", value[1]) or value[1] in {".", ".."}:
            raise ValueError(f"{path}:{n}: unsupported dynamic library name or readelf format")
        if tag[1] == "NEEDED":
            needed.append((value[1], ref))
        elif soname is not None:
            raise ValueError(f"{path}:{n}: duplicate SONAME")
        else:
            soname, soname_ref = value[1], ref
    if not (needed or soname or complete):
        raise ValueError(f"{path}: expected GNU readelf -dW text containing dynamic tags")
    return Dynamic(needed, soname, soname_ref, complete if extractor or count == expected_count else None)


def absolute_target(s):
    return isinstance(s, str) and s.startswith("/") and str(PurePosixPath(s)) == s and ".." not in s.split("/") and not s.startswith("//")


def read_map(path):
    data = json.loads(read_text(path))
    if not isinstance(data, dict) or set(data) != {"search_dirs", "objects"}:
        raise ValueError("ELF map requires search_dirs and objects")
    dirs, objects = data["search_dirs"], data["objects"]
    if not isinstance(dirs, list) or not dirs or not all(absolute_target(s) for s in dirs):
        raise ValueError("ELF search_dirs must be a nonempty ordered list of absolute target directories")
    if not isinstance(objects, dict) or not objects:
        raise ValueError("ELF objects must map target paths to readelf captures")
    result, expected, files = {}, {}, []
    for dest, spec in objects.items():
        if (not absolute_target(dest) or not isinstance(spec, dict) or set(spec) - {"readelf", "expect_soname"}
                or not isinstance(spec.get("readelf"), str) or not spec["readelf"]):
            raise ValueError(f"invalid ELF object map for {dest}")
        src = path.parent / spec["readelf"]
        files.append(src)
        result[dest] = dynamic_tags(src)
        if "expect_soname" in spec:
            expected[dest] = spec["expect_soname"]
            if not isinstance(expected[dest], str) or not re.fullmatch(r"[A-Za-z0-9_+.-]+", expected[dest]):
                raise ValueError("expected a literal ABI name for expect_soname")
    return dirs, result, expected, files


def elf_findings(mapped, inventory, buildfile, digest, declarations=None):
    dirs, metadata, expected, _ = mapped
    space = ImagePaths(inventory)
    findings = []
    for dest, tags in metadata.items():
        obj = inventory.get(dest)
        if not obj or obj.kind != "file":
            findings.append(Finding("warning", "ELF_OBJECT_UNAVAILABLE",
                f"The mapped ELF object {dest} is absent or not a regular inventory entry. Check the capture-to-image mapping.", []))
            continue
        if dest in expected and tags.soname != expected[dest]:
            if tags.soname is None and not tags.complete_ref:
                findings.append(Finding("warning", "ELF_SONAME_UNKNOWN",
                    f"{dest}: the partial capture cannot establish whether the expected SONAME {expected[dest]} is present.",
                    [obj.ref]))
            else:
                fix = suggestion("Copy linker option", "-Wl,-soname," + expected[dest],
                                 "Apply this option when relinking the owned provider, then capture readelf -dW again.")
                findings.append(Finding("error", "ELF_SONAME_CONTRACT",
                    f"{dest} declares {tags.soname or 'no DT_SONAME'}; the configured ABI name is {expected[dest]}.",
                    [obj.ref, tags.soname_ref or tags.complete_ref], fix))
        for name, ref in tags.needed:
            searched = []
            for folder in dirs:
                target = str(PurePosixPath(folder) / name)
                resolved = space.resolve(target)
                searched.extend(resolved.refs)
                provider = inventory.get(resolved.path)
                if resolved.status == "resolved" and provider and provider.kind == "file":
                    provider_tags = metadata.get(resolved.path)
                    if provider_tags and provider_tags.soname and provider_tags.soname != name:
                        findings.append(Finding("warning", "ELF_SONAME_MISMATCH",
                            f"{dest} requests {name}; the first matching provider declares {provider_tags.soname}. Verify the ABI.",
                            list(dict.fromkeys([ref, *resolved.refs, provider_tags.soname_ref]))))
                    break
                if resolved.status == "undetermined":
                    findings.append(Finding("warning", "ELF_LOOKUP_UNKNOWN", f"Could not resolve {target} conclusively.", [ref, *resolved.refs]))
                    break
            else:
                target = str(PurePosixPath(dirs[0]) / name)
                directive = "[type=file] " + target + "=" + name
                fix = suggestion("Copy mkifs entry", directive, "Add this mapping to the buildfile after confirming the correct SDK library.")
                if buildfile and target in (declarations or {}):
                    fix = None
                elif buildfile and re.fullmatch(r"/[A-Za-z0-9._+/-]+", target):
                    fix = repair_action(buildfile, digest, ["--library", target],
                        "PowerShell · prepares a sibling buildfile. Verify the SDK source and rebuild the image.")
                findings.append(Finding("error", "ELF_NEEDED_MISSING",
                    f"{dest} requires {name}; no regular provider was found in {', '.join(dirs)}.",
                    list(dict.fromkeys([ref, obj.ref, *searched])), fix))
    return findings
