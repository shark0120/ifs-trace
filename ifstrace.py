"""IFS Trace — host-side review of QNX 8 boot image inputs and inventory."""
import argparse
from hashlib import sha256
from dataclasses import asdict
from html import escape
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
from urllib.parse import quote

from ifs_model import Finding, parse_build, parse_listing, read_text
from ifs_links import ImagePaths, link_regressions
from ifs_app_config import inspect_config
from ifs_partition import partition_review
from ifs_audit import elf_findings, permission_changes, ps_quote, read_map, suggestion


def policy_from(path):
    if not path:
        return {}
    data = json.loads(read_text(path))
    keys = {"required_paths", "required_launches", "required_scripts"}
    if not isinstance(data, dict) or set(data) - keys:
        raise ValueError("supported policy keys: required_paths, required_launches, required_scripts")
    for key, values in data.items():
        if not isinstance(values, list) or any(not isinstance(s, str) or not s for s in values):
            raise ValueError(f"policy {key} must be a list of nonempty strings")
        if key in {"required_paths", "required_scripts"} and any(not s.startswith("/") for s in values):
            raise ValueError(f"{key} must use absolute target paths")
    return data


def compare(left, right, old_build, new_build):
    findings = []
    for path in sorted(left.entries.keys() | right.entries.keys()):
        before, after = left.entries.get(path), right.entries.get(path)
        refs = []
        for image, build in ((before, old_build), (after, new_build)):
            if image:
                refs.append(image.ref)
                if build and path in build.entries:
                    refs.append(build.entries[path].ref)
        if not before:
            code, msg = "IMAGE_ADDED", path
        elif not after:
            code, msg = "IMAGE_REMOVED", path
        elif (before.size, before.kind, before.link) != (after.size, after.kind, after.link):
            def desc(entry):
                return f"{entry.kind} {entry.size} B" + (f" -> {entry.link}" if entry.link else "")
            code, msg = "IMAGE_CHANGED", f"{path} | {desc(before)} to {desc(after)}"
        else:
            continue
        findings.append(Finding("change", code, msg, refs))
    if not findings and left.checksum and right.checksum and left.checksum != right.checksum:
        findings.append(Finding("change", "IMAGE_CHECKSUM", "Image checksum changed with identical visible inventory. Inspect file content or image metadata.", []))
    return findings


def requirements(model, previous, image, policy):
    findings = []
    required_scripts = set(policy.get("required_scripts", []))
    for path in dict.fromkeys([*policy.get("required_paths", []), *policy.get("required_scripts", [])]):
        inventory = image.entries if image else model.entries
        if path in inventory and (image or path not in model.unavailable):
            continue
        refs = list(model.scripts.get(path, [])) if path in required_scripts else []
        if previous and path in previous.entries:
            refs.append(previous.entries[path].ref)
        if path in model.entries:
            refs.append(model.entries[path].ref)
        alternatives = [p for p in inventory if p != path and PurePosixPath(p).name == PurePosixPath(path).name]
        msg = f"{path} is required and absent from the " + ("candidate image inventory." if image else "explicit declarations.")
        if not image and path in model.unavailable:
            msg = f"{path} is required, but its declared host source is missing from the configured lookup paths."
        if alternatives:
            msg += " Same basename at " + ", ".join(alternatives) + "."
            for alt in alternatives:
                refs.append(inventory[alt].ref)
                if image and alt in model.entries:
                    refs.append(model.entries[alt].ref)
        findings.append(Finding("error", "REQUIRED_PATH", msg, list(dict.fromkeys(refs))))
    for exe in policy.get("required_launches", []):
        if exe not in model.launches:
            refs = list(previous.launches.get(exe, [])) if previous else []
            if model.script_ref:
                refs.append(model.script_ref)
            findings.append(Finding("error", "REQUIRED_LAUNCH", f"Startup script no longer invokes {exe}."
                if previous and exe in previous.launches else f"Startup script must invoke {exe}.", refs))
    inventory = image.entries if image else model.entries
    for path, refs in model.scripts.items():
        if path not in inventory and path not in required_scripts:
            findings.append(Finding("warning", "SHELL_SCRIPT_PATH",
                f"The startup shell reads {path}, which is absent from the inspected inventory. Check its declaration or runtime mount.", refs))
        elif path in inventory and inventory[path].kind in {"dir", "directory"}:
            findings.append(Finding("error" if path in required_scripts else "warning", "SHELL_SCRIPT_TYPE",
                f"The startup shell reads {path} as a script, but the inspected entry is a directory.",
                [*refs, inventory[path].ref]))
    old_scripts = previous.scripts if previous else {}
    for path in sorted((required_scripts | old_scripts.keys()) - model.scripts.keys()):
        refs = list(old_scripts.get(path, []))
        if model.script_ref:
            refs.append(model.script_ref)
        required = path in required_scripts
        findings.append(Finding("error" if required else "change",
            "REQUIRED_SCRIPT_LAUNCH" if required else "SHELL_SCRIPT_LAUNCH_REMOVED",
            f"No startup sh/ksh invocation references {path}.", refs))
    return findings


def get_inventory(path, native):
    if native:
        result = subprocess.run(["dumpifs", str(path.resolve())], capture_output=True, timeout=90)
        if result.returncode:
            raise ValueError(f"dumpifs failed on {path}: {result.stderr.decode(errors='replace').strip()}")
        return parse_listing(result.stdout.decode("utf-8-sig"), f"dumpifs({path.as_posix()})")
    return parse_listing(read_text(path), path.as_posix())


def review(args):
    findings, notes = [], []
    current = prior = left = right = None
    policy = {}
    if args.action == "check":
        def build(path, verify=False):
            cwd = args.cwd if verify and not args.declarations_only else None
            return parse_build(read_text(path), path.as_posix(), cwd, args.search)
        current = build(args.buildfile, True)
        prior = build(args.baseline) if args.baseline else None
        findings += current.findings
        notes.append(f"Candidate: {args.buildfile.as_posix()}.")
        if prior:
            notes.append(f"Baseline: {args.baseline.as_posix()}.")
        if args.declarations_only:
            notes.append("Declaration review only. Host source availability was not checked.")
        else:
            notes.append(f"{current.unchecked} bare host name(s) deferred to SDK lookup. Bootstrap binaries are checked for order only.")
            if current.sdk_sources:
                notes.append(f"{current.sdk_sources} host mapping(s) using QNX_TARGET or embedded search attributes deferred to mkifs.")
        if prior and prior.boot_ref and not current.boot_ref:
            findings.append(Finding("error", "BOOT_REMOVED", "Candidate omits the baseline bootstrap.", [prior.boot_ref]))
    native = bool(args.images)
    pair = args.images or args.listings
    if pair:
        left, right = (get_inventory(p, native) for p in pair)
        origin = "Live dumpifs on supplied binaries" if native else (
            "Handwritten demonstration listings" if args.fixture else "Imported plain listings (origin unverified)")
        notes.append(f"{origin}: {pair[0].as_posix()} → {pair[1].as_posix()}.")
        notes.append(f"Image checksums: {left.checksum or 'unreported'} → {right.checksum or 'unreported'}. Path comparison uses type, byte length and symlink destination; equal-sized content edits cannot be localized.")
        findings += compare(left, right, prior, current)
    elif args.action == "diff":
        raise ValueError("diff needs --listings OLD NEW or --images OLD NEW")
    if args.fixture and not args.listings:
        raise ValueError("--fixture applies only to imported --listings")
    if current:
        policy = policy_from(args.policy)
        findings += requirements(current, prior, right, policy)
        notes.append("Policy: " + (args.policy.as_posix() if args.policy else "none") + ".")
        for exe, refs in current.launches.items():
            inventory = right.entries if right else current.entries
            if exe.startswith("/") and exe not in inventory:
                findings.append(Finding("warning", "LAUNCH_PATH", f"{exe} is absent from the inspected inventory. Check external mounts or early path mappings.", refs))
        if prior:
            for exe in sorted(prior.launches.keys() - current.launches.keys() - set(policy.get("required_launches", []))):
                findings.append(Finding("change", "LAUNCH_REMOVED", f"Baseline startup invocation removed: {exe}", prior.launches[exe]))
    if left or prior:
        if left:
            old_paths, new_paths = ImagePaths(left.entries), ImagePaths(right.entries)
        else:
            old_paths = ImagePaths(prior.entries)
            new_paths = ImagePaths(current.entries)
        required = set(policy.get("required_paths", [])) | set(policy.get("required_scripts", []))
        findings.extend(link_regressions(old_paths, new_paths, required))
    digest = sha256(args.buildfile.read_bytes()).hexdigest() if current else None
    if current and prior:
        findings.extend(permission_changes(prior, current, args.buildfile, digest))
        notes.append("UID and mode checks compare literal numeric buildfile attributes. Inherited numeric attributes retain their source lines. Unspecified or symbolic values are unknown.")
    elif pair:
        notes.append("UID and modes are unknown in these plain inventory rows.")
    if args.elf_inputs:
        inventory = right.entries if right else current.entries
        findings.extend(elf_findings(args.elf_inputs, inventory, args.buildfile if current else None, digest,
                                     current.entries if current else None))
        notes.append(f"ELF map: {args.elf_map.as_posix()}. Search order: {', '.join(args.elf_inputs[0])}. "
                     "Unmapped or uncaptured dynamic tags are unknown. Results apply to the configured image search directories.")
        for path, tags in args.elf_inputs[1].items():
            identity = tags.soname or ("absent" if tags.complete_ref else "unknown (partial capture)")
            needs = ", ".join(name for name, _ in tags.needed) or ("none" if tags.complete_ref else "unknown")
            notes.append(f"{path} evidence: DT_NEEDED {needs}; DT_SONAME {identity}.")
    else:
        notes.append("ELF dependencies and SONAMEs are unknown without a mapped dynamic table.")
    if prior and current:
        for f in findings:
            if f.code == "REQUIRED_LAUNCH" and f.refs and f.refs[0].file == args.baseline.as_posix():
                # Only offer a whole single-line invocation, not part of a continuation.
                lines = read_text(args.baseline).splitlines()
                index = f.refs[0].line - 1
                if not lines[index].rstrip().endswith(chr(92)) and not (index and lines[index-1].rstrip().endswith(chr(92))):
                    f.repair = suggestion("Copy startup command", lines[index].strip(), "Restore this baseline command inside the candidate startup script.")
    data = {"tool": "IFS Trace", "notes": notes}
    if getattr(args, "app_config", None):
        result = inspect_config(args.app_config, current, prior)
        data["app_config"] = asdict(result)
        notes.append("Application config checks a selected physical command line against explicit candidate partition declarations. Runtime execution and file readability are unverified.")
        if result.level != "info":
            findings.append(result)
    data["findings"] = [asdict(item) for item in findings]
    return data


def location(ref):
    return f"{ref['file']}:{ref['line']}"


def apply_exit_policy(data, require_evidence):
    blocked = any(f["level"] == "error" for f in data["findings"])
    if not require_evidence:
        return int(blocked)
    if blocked:
        code, status = 1, "blocked"
    elif data["app_config"]["code"] == "APP_CONFIG_DECLARED":
        code, status = 0, "passed"
    else:
        code, status = 3, "inconclusive"
    data["ci_decision"] = {"policy": "require-app-config-evidence", "status": status, "exit_code": code}
    return code


def ci_summary(decision):
    return f"CI {decision['status']} (exit {decision['exit_code']}) - Application config evidence required"


REPORT_SCRIPT = """<script>
function filePath(href) {
  const url = new URL(href, document.baseURI);
  const path = decodeURIComponent(url.pathname);
  if (url.hostname) return '//' + url.hostname + path;
  return /^\\/[A-Za-z]:\\//.test(path) ? path.slice(1) : path;
}
if (location.protocol === 'file:') {
  const quote = value => "'" + value.replace(/['‘’‚‛]/g, char => char + char) + "'";
  for (const code of document.querySelectorAll('pre[data-helper]')) {
    code.textContent = 'python ' + quote(filePath(code.dataset.helper)) + ' ' +
                       quote(filePath(code.dataset.candidate)) + ' ' + code.dataset.arguments;
  }
}
const rows = [...document.querySelectorAll('tr[data-level]')];
const filters = [...document.querySelectorAll('button[data-filter]')];
for (const button of filters) button.addEventListener('click', () => {
  for (const choice of filters) choice.setAttribute('aria-pressed', String(choice === button));
  for (const row of rows) row.hidden = button.dataset.filter !== 'all' && row.dataset.level !== button.dataset.filter;
  const visible = rows.filter(row => !row.hidden).length;
  document.getElementById('visible').textContent = visible + ' of ' + rows.length + ' findings shown';
});
for (const button of document.querySelectorAll('button.copy')) button.addEventListener('click', async () => {
  const code = button.parentElement.querySelector('pre');
  const status = button.parentElement.querySelector('[role=status]');
  try {
    await navigator.clipboard.writeText(code.textContent);
    status.textContent = 'Copied';
  } catch {
    const range = document.createRange();
    range.selectNodeContents(code);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    let copied = false;
    try { copied = document.execCommand('copy'); } catch {}
    status.textContent = copied ? 'Copied' : 'Selected. Press Ctrl+C or Command+C.';
  }
});
</script>"""


def report_target(path, report):
    path = Path(path).resolve()
    try:
        relative = Path(os.path.relpath(path, report.resolve().parent)).as_posix()
    except ValueError:  # Windows volumes with no relative path between them.
        return path.as_posix(), path.as_uri()
    return relative, quote(relative, safe="/.")


def html_report(data, sources=None, report_path=None):
    rows = []
    order = {"error": 0, "warning": 1, "change": 2}
    def evidence_for(references):
        evidence = []
        for ref in references:
            label = escape(location(ref))
            lines = (sources or {}).get(ref["file"], [])
            if 0 < ref["line"] <= len(lines):
                snippet = escape(lines[ref["line"] - 1])
                link = ""
                if report_path is not None:
                    _, href = report_target(ref["file"], report_path)
                    link = f'<a href="{escape(href)}">Open source file</a>'
                evidence.append(f"<details><summary>{label}</summary><pre>{snippet}</pre>{link}</details>")
            else:
                evidence.append(f"<div>{label}</div>")
        return "".join(evidence)

    for f in sorted(data["findings"], key=lambda f: order[f["level"]]):
        refs = evidence_for(f["refs"])
        repair = ""
        if action := f.get("repair"):
            command = action["command"]
            attrs = ""
            if report_path is not None and "helper" in action:
                helper, helper_href = report_target(action["helper"], report_path)
                candidate, candidate_href = report_target(action["candidate"], report_path)
                command = "python " + ps_quote(helper) + " " + ps_quote(candidate) + " " + action["arguments"]
                attrs = (f' data-helper="{escape(helper_href)}" data-candidate="{escape(candidate_href)}"'
                         f' data-arguments="{escape(action["arguments"])}"')
            repair = (f'<details class="repair"><summary>Suggested repair</summary><p>{escape(action["note"])}</p>'
                      f'<pre{attrs}>{escape(command)}</pre><button type="button" class="copy">{escape(action["label"])}</button> '
                      '<span role="status"></span></details>')
        rows.append(f'<tr data-level="{f["level"]}"><td><b class="{f["level"]}">{f["level"]}</b><small>{f["code"]}</small></td>'
                    f'<td>{escape(f["message"])}{repair}</td><td class="refs">{refs}</td></tr>')
    app_section = ""
    app = data.get("app_config")
    if app and app["level"] == "info":
        app_section = (f'<section><h2>Application config verified in declarations</h2><p>{escape(app["message"])}</p>'
                       f'<div class="refs">{evidence_for(app["refs"])}</div></section>')
    for proof in data.get("partition_files_verified", []):
        app_section += (f'<section><h2>{escape(proof["message"])}</h2>'
                        f'<div class="refs">{evidence_for(proof["refs"])}</div></section>')
    notes = "".join(f"<li>{escape(n)}</li>" for n in data["notes"])
    errors = sum(f["level"] == "error" for f in data["findings"])
    status = f"{errors} blocking finding{'s' if errors != 1 else ''}" if errors else "No blocking findings"
    if decision := data.get("ci_decision"):
        status = ci_summary(decision)
    provenance = next((n.split(": ", 1)[0] for n in data["notes"] if "listings" in n or n.startswith("Live dumpifs")), "Buildfile analysis")
    controls = []
    for level, label in [("all", "All"), ("error", "Blocking"), ("warning", "Warnings"), ("change", "Changes")]:
        count = sum(level == "all" or f["level"] == level for f in data["findings"])
        pressed = "true" if level == "all" else "false"
        controls.append(f'<button type="button" data-filter="{level}" aria-pressed="{pressed}">{label} ({count})</button>')
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>IFS Trace | Boot image review</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#f3f4ef;color:#182a29;font:16px/1.5 system-ui,sans-serif}}
main{{max-width:1060px;margin:4vh auto;padding:clamp(14px,4vw,54px)}}header{{border-top:5px solid #174d44;padding:20px 0}}
h1{{font-size:clamp(38px,6vw,68px);letter-spacing:-.06em;line-height:1;margin:8px 0 18px}}h2{{margin:32px 0 12px}}
p{{margin:0;color:#425651}}section{{overflow:auto}}table{{background:white;border-collapse:collapse;width:100%;font-size:15px}}
td,th{{border-bottom:1px solid #ced7cf;text-align:left;padding:12px;vertical-align:top}}th{{background:#173b36;color:white}}
small,.refs,pre{{font:12px/1.5 ui-monospace,monospace}}.refs,td{{overflow-wrap:anywhere}}small{{display:block}}b{{text-transform:uppercase;font-size:12px}}
summary{{cursor:pointer;color:#235c51}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;padding:6px;background:#eef4f1}}
.error{{color:#a72c23}}.warning{{color:#86510c}}.change{{color:#23655d}}li{{margin-bottom:6px}}
nav{{display:flex;gap:.4rem;flex-wrap:wrap;margin:8px 0}}button{{font:inherit;font-size:14px;background:white;border:1px solid #657e74;border-radius:4px;padding:6px 12px;cursor:pointer;color:#173b36}}button[aria-pressed=true]{{background:#173b36;color:white}}button:focus-visible,summary:focus-visible{{outline:3px solid #c07622}}.repair{{margin-top:8px}}.repair p,#visible{{font-size:13px}}#visible{{margin-bottom:10px}}tr[hidden]{{display:none}}
</style><main><header><p>IFS Trace · QNX SDP 8.0</p><h1>Boot image review</h1><strong>{status}</strong> · {escape(provenance)}</header>
<nav aria-label="Filter findings">{''.join(controls)}</nav><p id="visible" role="status">{len(rows)} of {len(rows)} findings shown</p>
<section><table><thead><tr><th>Finding</th><th>Observation</th><th>Evidence · file:line</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="3">No findings for the selected checks.</td></tr>'}</tbody></table></section>
{app_section}<h2>Inputs and coverage</h2><ul>{notes}</ul></main>{REPORT_SCRIPT}</html>"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    check = commands.add_parser("check", help="audit build declarations, startup and project policy")
    check.add_argument("buildfile", type=Path)
    check.add_argument("--baseline", type=Path)
    check.add_argument("--declarations-only", action="store_true", help="review target paths and startup without checking host source availability")
    check.add_argument("--policy", type=Path)
    partition = commands.add_parser("partition", help="look up explicit declarations across selected partition fragments")
    partition.add_argument("fragments", type=Path, nargs="+", metavar="FRAGMENT")
    partition.add_argument("--require-file", action="append", default=[], metavar="PATH",
                           help="require a unique regular-file declaration relative to the partition root; repeatable")
    for sub in (check, partition):
        sub.add_argument("--app-config", nargs=4, required=sub is partition,
                         metavar=("STARTUP", "LINE", "COMMAND:OPTION", "MOUNT"),
                         help="verify one literal config path, e.g. startup.sh 29 sensor:-c /system")
        sub.add_argument("--require-app-config-evidence", action="store_true",
                         help="require --app-config to verify a declaration; exit 3 if inconclusive, 1 for blocking findings")
    check.add_argument("--cwd", default=Path("."), type=Path, help="host mkifs working directory")
    check.add_argument("--search", action="append", default=[], type=Path, help="explicit host search folder, repeatable")
    diff = commands.add_parser("diff", help="compare two image inventories")
    for sub in (check, diff):
        pair = sub.add_mutually_exclusive_group()
        pair.add_argument("--listings", type=Path, nargs=2, metavar=("OLD", "NEW"))
        pair.add_argument("--images", type=Path, nargs=2, metavar=("OLD", "NEW"), help="invoke dumpifs on both .ifs files")
        sub.add_argument("--fixture", action="store_true", help="label both listings as handwritten")
        sub.add_argument("--elf-map", type=Path, help="map target objects to readelf dynamic evidence and ordered library directories")
    partition.set_defaults(elf_map=None, images=None, listings=None)
    for sub in (check, diff, partition):
        sub.add_argument("--html", type=Path, help="also write a standalone report")
        sub.add_argument("--json", action="store_true", help="print machine-readable report")
    args = parser.parse_args(argv)
    try:
        strict = getattr(args, "require_app_config_evidence", False)
        if strict and not args.app_config:
            raise ValueError("--require-app-config-evidence requires --app-config")
        args.elf_inputs = read_map(args.elf_map) if args.elf_map else None
        data = partition_review(args) if args.action == "partition" else review(args)
        exit_code = apply_exit_policy(data, strict)
        if args.html:
            inputs = [getattr(args, k, None) for k in ("buildfile", "baseline", "policy")]
            inputs.extend(getattr(args, "fragments", []))
            if getattr(args, "app_config", None):
                inputs.append(Path(args.app_config[0]))
            inputs.extend(args.images or args.listings or [])
            if args.elf_inputs:
                inputs.extend([args.elf_map, *args.elf_inputs[3]])
            if any(p and (p.resolve() == args.html.resolve() or
                          (args.html.exists() and p.samefile(args.html))) for p in inputs):
                raise ValueError("HTML report must have a separate output path")
            sources = {p.as_posix(): read_text(p).splitlines() for p in inputs
                       if p and p not in (args.images or []) and p != getattr(args, "policy", None)}
            args.html.write_text(html_report(data, sources, args.html), encoding="utf-8")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"IFS Trace: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=True))
    else:
        for note in data["notes"]:
            print(note.replace("→", "->"))
        app = data.get("app_config")
        if app and app["level"] == "info":
            print(app["code"], app["message"], ", ".join(location(r) for r in app["refs"]))
        for proof in data.get("partition_files_verified", []):
            print(proof["code"], proof["message"], ", ".join(location(r) for r in proof["refs"]))
        for f in data["findings"]:
            refs = ", ".join(location(r) for r in f["refs"])
            print(f"{f['level'].upper()} {f['code']}  {f['message']}  {refs}")
        print(f"{len(data['findings'])} finding(s)")
        if strict:
            print(ci_summary(data["ci_decision"]))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
