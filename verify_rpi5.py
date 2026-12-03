"""Replay a pinned official QNX 8 Raspberry Pi 5 BSP and two local one-line regressions."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent
CASE = Path("evidence/qnx-rpi5")
LOCAL = CASE / "local"
COMMIT = "573dda1a1ca387551e5413eeb84db5a4721e5ce3"
URL = f"https://raw.githubusercontent.com/qnx/bsp_raspberrypi-bcm2712-rpi5/{COMMIT}/images/rpi5.build"
DIGEST = "5171f670b64e49f9057dfd96a6b2531e14dee236a43dfdfcbf4bd69e56176b35"


def replay(offline):
    original = LOCAL / "rpi5.build"
    p = ROOT / original
    if p.is_file() or offline:
        raw = p.read_bytes()
    else:
        with urlopen(URL, timeout=30) as response:
            raw = response.read()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("upstream file differs from the pinned SHA-256")
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.is_file():
        p.write_bytes(raw)
    text = raw.decode("utf-8").replace("\r\n", "\n")
    # These mutations keep every upstream physical line number.
    cases = [
        ("rpi5", None, "", "", None, []),
        ("renamed", 864, "fan_start.sh", "fan_old.sh", "REQUIRED_PATH", [106, 864]),
        ("unlaunched", 106, "ksh /proc/boot/fan_start.sh", "# removed for test", "REQUIRED_SCRIPT_LAUNCH", [106, 15]),
    ]
    print("Official BSP:", COMMIT, "\nSHA-256:", DIGEST)
    for name, line, needle, replacement, expected, expected_lines in cases:
        candidate = LOCAL / f"{name}.build"
        if line:
            lines = text.splitlines(keepends=True)
            if lines[line - 1].count(needle) != 1:
                raise ValueError(f"mutation anchor changed on line {line}")
            lines[line - 1] = lines[line - 1].replace(needle, replacement)
            (ROOT / candidate).write_bytes("".join(lines).encode())
        args = ["ifstrace.py", "check", candidate.as_posix(), "--baseline", original.as_posix(),
                "--declarations-only", "--policy", (CASE / "fan-policy.json").as_posix(), "--json",
                "--html", (LOCAL / f"{name}.html").as_posix()]
        run = subprocess.run([sys.executable, "-B", *args], cwd=ROOT, capture_output=True)
        if run.returncode != int(bool(expected)):
            raise ValueError(f"{name}: unexpected exit {run.returncode}: {run.stderr.decode(errors='replace')}")
        findings = json.loads(run.stdout)["findings"]
        codes = [f["code"] for f in findings]
        if codes != ([expected] if expected else []):
            raise ValueError(f"{name}: unexpected findings {codes}")
        refs = findings[0]["refs"] if findings else []
        if [r["line"] for r in refs] != expected_lines:
            raise ValueError(f"{name}: unexpected references {refs}")
        print(name, "exit", run.returncode, expected or "clean", *(f"{r['file']}:{r['line']}" for r in refs))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="require an existing pinned local buildfile")
    try:
        replay(parser.parse_args().offline)
    except (OSError, ValueError) as exc:
        sys.exit(f"BSP replay failed: {exc}")
