"""Look up independent literal declarations in a caller-selected partition."""
from dataclasses import asdict
from pathlib import PurePosixPath

from ifs_app_config import canonical, inspect_config, partition_uncertainty
from ifs_model import Build, Finding, parse_build, read_text


def partition_review(args):
    by_path = {}
    names = {}
    notes = ["Partition declaration lookup only. Each input is read independently. "
             "Source selection, assembly order, host files and the final image are unverified."]
    for source in args.fragments:
        if source.name in names:
            raise ValueError(f"Select the effective snippet before lookup: {names[source.name]} and {source} share a filename.")
        names[source.name] = source
        parse_build(read_text(source), source.as_posix(), partition_entries=by_path)
        notes.append("Partition source: " + source.as_posix())

    model = Build()
    collisions = {}
    for path, entries in by_path.items():
        if len(entries) == 1:
            model.entries[path] = entries[0]
        else:
            collisions[path] = entries
            locations = ", ".join(f"{e.ref.file}:{e.ref.line}" for e in entries)
            notes.append(f"Multiple declarations for {path}; no provider selected. {locations}")

    app = inspect_config(args.app_config, model, None, collisions)
    findings = [] if app.level == "info" else [app]
    verified = []
    for path in dict.fromkeys(args.require_file):
        if not canonical(path) or path == "/":
            raise ValueError("--require-file needs a canonical absolute partition-relative path")
        entry = model.entries.get(path)
        reason, refs = partition_uncertainty(path, model.entries, collisions)
        if not reason:
            key = PurePosixPath(path)
            refs = [e.ref for part in (key, *key.parents)
                    if (e := model.entries.get(str(part))) and e.kind == "link"]
            if refs:
                reason = "The path traverses a link whose runtime target is unverified."
        if reason:
            findings.append(Finding("error", "PARTITION_FILE_UNRESOLVED", f"Cannot verify required file {path}. {reason}", refs))
        elif entry and entry.kind == "file":
            verified.append(asdict(Finding("info", "PARTITION_FILE_DECLARED", f"Declared regular file {path}.", [entry.ref])))
        else:
            findings.append(Finding("error", "PARTITION_FILE_MISSING",
                                    f"No regular file declared at {path} in the supplied sources.", [entry.ref] if entry else []))
    return {"tool": "IFS Trace", "notes": notes, "app_config": asdict(app),
            "partition_files_verified": verified, "findings": [asdict(f) for f in findings]}
