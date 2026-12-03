"""Reproduce two single-line symlink regressions from pinned QNX sources on the host."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import replay_qnx
import verify_rpi5


ROOT = Path(__file__).resolve().parent
CASE = Path("evidence/link-targets")
LOCAL = CASE / "local"


def omit_line(source, output, number, expected):
    lines = (ROOT / source).read_bytes().splitlines(keepends=True)
    if lines[number - 1].strip() != expected:
        raise ValueError(f"unexpected source at {source}:{number}")
    lines[number - 1] = b"\n"
    (ROOT / output).write_bytes(b"".join(lines))


def review(name, args, exit_code, codes, link_lines):
    html = LOCAL / f"{name}.html"
    run = subprocess.run([sys.executable, "-B", "ifstrace.py", *map(str, args), "--json", "--html", str(html)],
                         cwd=ROOT, capture_output=True)
    if run.returncode != exit_code:
        raise ValueError(f"{name}: exit {run.returncode}, expected {exit_code}. {run.stderr.decode(errors='replace')}")
    findings = json.loads(run.stdout)["findings"]
    if [f["code"] for f in findings] != codes:
        raise ValueError(f"{name}: unexpected findings {findings!r}")
    if link_lines and [r["line"] for r in findings[-1]["refs"]] != link_lines:
        raise ValueError(f"{name}: unexpected evidence {findings[-1]!r}")
    print(f"{name}: exit {exit_code}, {', '.join(codes) or 'clean'}")
    for f in findings:
        print(" ", f["message"], *[f"{r['file']}:{r['line']}" for r in f["refs"]])


def replay(offline):
    verify_rpi5.replay(offline)
    dump_paths, _ = replay_qnx.capture_inputs(offline)
    bsp = verify_rpi5.LOCAL / "rpi5.build"
    dump = dump_paths[1]
    no_ksh, no_libc = LOCAL / "no-ksh.build", LOCAL / "no-libc.dump"
    (ROOT / LOCAL).mkdir(parents=True, exist_ok=True)
    omit_line(bsp, no_ksh, 572, b"/bin/ksh=ksh")
    omit_line(dump, no_libc, 14, b"554000    ad000     ---- libc.so.6")
    options = ["--baseline", bsp, "--declarations-only", "--policy", CASE / "required.json"]
    review("bsp-control", ["check", bsp, *options], 0, [], [])
    review("no-ksh", ["check", no_ksh, *options], 1, ["LINK_TARGET_LOST"], [120, 572, 120])
    review("dump-control", ["diff", "--listings", dump, dump], 0, [], [])
    review("no-libc", ["diff", "--listings", dump, no_libc], 0,
           ["IMAGE_REMOVED", "LINK_TARGET_LOST"], [13, 14, 13])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="require both previously verified local input caches")
    try:
        replay(parser.parse_args().offline)
    except (OSError, ValueError) as exc:
        sys.exit(f"Link replay failed: {exc}")
