from dataclasses import dataclass
from pathlib import PurePosixPath

from ifs_model import Finding, Ref


@dataclass
class Resolution:
    status: str
    path: str
    refs: list[Ref]


class ImagePaths:
    """Resolve paths entirely within one declared or captured image namespace."""

    def __init__(self, entries):
        self.entries = entries
        self.dirs = {"/"}
        for path in entries:
            parent = PurePosixPath(path).parent
            while str(parent) not in self.dirs:
                self.dirs.add(str(parent))
                parent = parent.parent

    def resolve(self, path):
        pending = path.split("/")[::-1]
        parents = []
        refs = []
        visited = set()
        while pending:
            name = pending.pop()
            if name in {"", "."}:
                continue
            if name == "..":
                if parents:
                    parents.pop()
                continue
            current = "/" + "/".join([*parents, name])
            obj = self.entries.get(current)
            if obj is None and current not in self.dirs:
                return Resolution("absent", current, refs)
            if obj is not None and obj.kind == "link":
                refs.append(obj.ref)
                state = current, tuple(pending)
                if state in visited:
                    return Resolution("link cycle", current, refs)
                if len(visited) >= 64 or not obj.link:
                    return Resolution("undetermined", current, refs)
                visited.add(state)
                if obj.link.startswith("/"):
                    parents.clear()
                # Expand before processing '..', including links in parent directories.
                pending.extend(reversed(obj.link.split("/")))
                continue
            if obj is not None and obj.kind not in {"dir", "directory"}:
                refs.append(obj.ref)
                if pending:
                    return Resolution("non-directory component", current, refs)
            parents.append(name)
        endpoint = "/" + "/".join(parents)
        if endpoint in self.entries and self.entries[endpoint].ref not in refs:
            refs.append(self.entries[endpoint].ref)
        return Resolution("resolved", endpoint, refs)


def link_regressions(old, new, required):
    findings = []
    for path, entry in sorted(new.entries.items()):
        if entry.kind != "link" or path not in old.entries:
            continue
        before = old.resolve(path)
        if before.status != "resolved":
            continue
        after = new.resolve(path)
        if after.status in {"resolved", "undetermined"}:
            continue
        message = (f"{path} previously resolved to {before.path}. "
                   f"The candidate chain stops at {after.path} ({after.status}).")
        refs = list(dict.fromkeys([*before.refs, *after.refs]))
        findings.append(Finding("error" if path in required else "warning",
                                "LINK_TARGET_LOST", message, refs))
    return findings
