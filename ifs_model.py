"""Read the documented, explicit subset of QNX SDP 8 buildfiles and dumpifs tables."""
from dataclasses import dataclass, field
from pathlib import Path
import posixpath
import re
import shlex


def read_text(path):
    raw = Path(path).read_bytes()
    return raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")


@dataclass(frozen=True)
class Ref:
    file: str
    line: int


@dataclass
class Entry:
    ref: Ref
    source: str = ""
    size: int | None = None
    link: str | None = None
    kind: str = "file"
    mode: int | None = None
    uid: int | None = None
    mode_ref: Ref | None = None
    uid_ref: Ref | None = None


@dataclass
class Finding:
    level: str
    code: str
    message: str
    refs: list[Ref]
    repair: dict | None = None


@dataclass
class Build:
    entries: dict = field(default_factory=dict)
    launches: dict = field(default_factory=dict)
    scripts: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    boot: list = field(default_factory=list)
    boot_ref: Ref | None = None
    script_ref: Ref | None = None
    unchecked: int = 0
    sdk_sources: int = 0
    unavailable: set = field(default_factory=set)


def error(ref, message):
    return ValueError(f"{ref.file}:{ref.line}: {message}")


def attributes(text, ref):
    values = {}
    if text.startswith("["):
        head, end, text = text[1:].partition("]")
        if not end:
            raise error(ref, "unclosed attribute list")
        for item in shlex.split(head):
            key, sep, value = item.partition("=")
            if sep:
                values[key] = value
            elif item[:1] in {"+", "-"}:
                values[item[1:]] = item.startswith("+")
            else:
                raise error(ref, f"unsupported attribute {item}")
    return values, text.strip()


def single_path(value, ref):
    value = value.strip()
    if not re.fullmatch(r'"[^"$\\]+"|[^\s"\'$\\{}*?]+', value):
        raise error(ref, "expected a literal path (use forward slashes and double quotes for spaces)")
    return value.strip('"')


def command(line, ref):
    attrs, rest = attributes(line, ref)
    tokens = shlex.split(rest, comments=True)
    for index, token in enumerate(tokens):
        if re.match(r"^[A-Za-z_]\w*=", token):
            continue
        if "$" in token:
            raise error(ref, "variable in command name is outside this reader's scope")
        return token, attrs, tokens[index + 1:]
    return "", attrs, []


def shell_script(exe, args):
    if exe not in {"sh", "ksh", "/bin/sh", "/bin/ksh", "/proc/boot/sh", "/proc/boot/ksh"}:
        return None
    if args[:1] == ["--"]:
        args = args[1:]
    if args and args[0].startswith("/") and not any(c in args[0] for c in "$*?[\x60"):
        return posixpath.normpath(args[0])
    return None


def parse_build(text, name, cwd=None, search=(), *, partition_entries=None):
    model = Build()
    defaults = {}
    default_refs = {}
    mode = None
    pending = ""
    segments = []
    start = None
    opening = None
    for number, raw in enumerate(text.splitlines(), 1):
        ref = Ref(name, number)
        line = raw.strip()
        if mode == "inline":
            if line == "}":
                mode = None
            continue
        segments.append((ref, line))
        if pending:
            ref = start
            line = pending + line
            pending = ""
        if line.endswith("\\"):
            pending, start = line[:-1] + " ", ref
            continue
        physical, segments = segments, []
        if not line or line.startswith("#"):
            continue
        if mode:
            if line == "}":
                mode = None
                continue
            try:
                exe, attrs, args = command(line, ref)
            except ValueError as exc:
                raise error(ref, str(exc)) from exc
            if not exe:
                continue
            script = shell_script(exe, args) if mode == "script" else None
            script_ref = ref
            if len(physical) > 1:
                # Attribute the executable to the physical line containing it, even
                # when one or more environment assignments start the logical line.
                prefix = ""
                found_exe = False
                for segment_ref, segment in physical:
                    prefix += segment.removesuffix("\\") + " "
                    try:
                        head, _, operands = command(prefix, segment_ref)
                        if head == exe and not found_exe:
                            ref = segment_ref
                            found_exe = True
                        if not script and found_exe:
                            break
                        if script and shell_script(head, operands) == script:
                            script_ref = segment_ref
                            break
                    except ValueError:
                        continue
            if mode == "boot":
                model.boot.append((exe, ref))
            elif attrs.get("external") or exe not in {"display_msg", "waitfor", "reopen", "procmgr_symlink"}:
                model.launches.setdefault(exe, []).append(ref)
                if script:
                    model.scripts.setdefault(script, []).append(script_ref)
            continue
        # Keep # inside a quoted pathname.
        line = re.sub(r'("[^"]*")|#.*$', lambda m: m[1] or "", line).strip()
        try:
            local, rest = attributes(line, ref)
        except ValueError as exc:
            raise error(ref, str(exc)) from exc
        supported = {"virtual", "script", "type", "prefix", "perms", "uid", "gid", "image",
                     "optional", "compress", "raw", "module", "mount", "keeplinked", "dperms", "search"}
        unknown = set(local) - supported
        if unknown:
            raise error(ref, f"unsupported build attribute(s): {', '.join(sorted(unknown))}")
        attrs = defaults | local
        if partition_entries is not None and (("virtual" in local or "script" in local) or (local and not rest)):
            raise error(ref, "partition lookup requires self-contained file declarations; global attributes and startup blocks require a full buildfile")
        if attrs.get("mount", "/") != "/":
            raise error(ref, "only root-mounted buildfiles are supported")
        if not rest:
            defaults.update(local)
            default_refs.update(dict.fromkeys(local, ref))
            continue
        left, eq, right = rest.partition("=")
        target = single_path(left, ref)
        source = ""
        sdk_source = False
        if eq and right.strip() != "{":
            # The target is still knowable when a host path uses the SDK root.
            sdk_source = bool(re.fullmatch(r"\$\{QNX_TARGET\}/[\w./+-]+", right.strip()))
            source = right.strip() if sdk_source else single_path(right, ref)
        kind = attrs.get("type", "file")
        if kind not in {"file", "dir", "link"}:
            raise error(ref, f"unsupported object type {kind}")
        if not eq and kind == "file":
            source = target
            if "/" in source:
                raise error(ref, "use explicit target=source for host paths with directories")
        if "virtual" in attrs:
            if right.strip() != "{" or model.boot_ref:
                raise error(ref, "expected one inline virtual bootstrap")
            mode, opening, model.boot_ref = "boot", ref, ref
            continue
        prefix = attrs.get("prefix", "proc/boot" if model.boot_ref else "")
        path = posixpath.normpath(posixpath.join("/", prefix, target))
        if "$" in path:
            raise error(ref, "variable in target path is unsupported")
        if path in model.entries and partition_entries is None:
            raise error(ref, f"duplicate target {path}; first declared on line {model.entries[path].ref.line}")
        model.entries[path] = Entry(ref, source, kind=kind, link=source if kind == "link" else None)
        entry = model.entries[path]
        if partition_entries is not None:
            partition_entries.setdefault(path, []).append(entry)
        mode_key = "dperms" if kind == "dir" else "perms"
        mode_value = str(attrs.get(mode_key, ""))
        if re.fullmatch(r"0?[0-7]{3,4}", mode_value):
            entry.mode = int(mode_value, 8)
            entry.mode_ref = ref if mode_key in local else default_refs[mode_key]
        uid_value = str(attrs.get("uid", ""))
        if re.fullmatch(r"[0-9]+", uid_value):
            entry.uid = int(uid_value)
            entry.uid_ref = ref if "uid" in local else default_refs["uid"]
        if right.strip() == "{":
            mode, opening = ("script" if attrs.get("script") else "inline"), ref
            if mode == "script":
                model.script_ref = ref
            continue
        if attrs.get("script"):
            raise error(ref, "only inline startup scripts are supported")
        if kind == "link" and not source:
            raise error(ref, "symlink is missing its destination")
        if kind in {"dir", "link"}:
            continue
        if not cwd:
            continue
        if sdk_source or "search" in attrs:
            model.sdk_sources += 1
            continue
        host = Path(source)
        choices = [host] if host.is_absolute() else []
        if not host.is_absolute():
            if "/" in source:
                choices.append(cwd / host)
            choices.extend(folder / host for folder in search)
        if not choices:
            model.unchecked += 1
        elif any(p.is_dir() for p in choices if p.exists()) and not any(p.is_file() for p in choices):
            raise error(ref, "recursive directory imports are outside this reader's scope")
        elif not any(p.is_file() for p in choices):
            model.unavailable.add(path)
            level = "warning" if attrs.get("optional") else "error"
            model.findings.append(Finding(level, "HOST_MISSING",
                f"{source} for {path} was absent from the configured host lookup paths.", [ref]))
    if pending or mode:
        raise error(start if pending else opening, "unfinished continuation or inline block")
    if model.boot_ref:
        first = model.boot[0] if model.boot else ("", model.boot_ref)
        last = model.boot[-1] if model.boot else ("", model.boot_ref)
        if not posixpath.basename(first[0]).startswith("startup-"):
            model.findings.append(Finding("error", "BOOT_START", "Expected startup-* first in bootstrap.", [first[1]]))
        if not re.fullmatch(r"procnto(?:-[\w-]+)?", posixpath.basename(last[0])):
            model.findings.append(Finding("error", "BOOT_KERNEL", "Expected procnto last in bootstrap.", [last[1]]))
    return model


@dataclass
class Listing:
    entries: dict
    checksum: str
    mount: str


def parse_listing(text, name):
    entries = {}
    columns = None
    trailer = False
    checksum = ""
    mount = "/"
    for number, line in enumerate(text.splitlines(), 1):
        ref = Ref(name, number)
        line = line.strip()
        if not line:
            continue
        if columns is None:
            columns = line.split()
            if columns not in (["Offset", "Size", "Name"], ["Offset", "Size", "Entry", "Name"]):
                raise error(ref, "expected dumpifs header: Offset Size [Entry] Name")
            continue
        if line.startswith("Checksums:"):
            m = re.fullmatch(r"Checksums:\s+image=(0x[\da-fA-F]+)\s+startup=(0x[\da-fA-F]+)", line)
            if not m or checksum:
                raise error(ref, "malformed or duplicate checksum footer")
            checksum = m[1].lower()
            continue
        fields = line.split(maxsplit=len(columns) - 1)
        if (len(fields) != len(columns) or checksum or trailer or
                not all(re.fullmatch(r"[0-9a-fA-F]+|----", f) for f in fields[:-1])):
            raise error(ref, "unexpected row in dumpifs table")
        offset, size, item = fields[0], fields[1], fields[-1]
        if item == "Image-trailer" and len(columns) == 4 and offset != "----" and size != "----":
            trailer = True
            continue
        if item.startswith("Image-header "):
            match = re.search(r"\bmountpoint=(/\S*)", item)
            if not match:
                raise error(ref, "unrecognized image mountpoint")
            mount = match[1]
            continue
        if item in {"*.boot", "startup.*", "Image-directory", "Root-dirent"} or item.startswith("Startup-header "):
            continue
        dest, arrow, link = item.partition(" -> ")
        path = posixpath.normpath(posixpath.join(mount, dest.lstrip("/")))
        if path in entries:
            raise error(ref, f"duplicate image entry {path}")
        kind = "link" if arrow else "directory" if offset == "----" else "file"
        entries[path] = Entry(ref, size=None if size == "----" else int(size, 16),
                              link=link if arrow else None, kind=kind)
    if not (checksum or trailer):
        raise ValueError(f"{name}: incomplete dumpifs table (missing checksum footer or image trailer)")
    return Listing(entries, checksum, mount)
