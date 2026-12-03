"""Build both bundled examples and verify the actual inventories with licensed QNX SDP 8."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp


ROOT = Path(__file__).resolve().parent


def run(out, label, command, expected=0):
    print(label, subprocess.list2cmdline([str(s) for s in command]), flush=True)
    result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=180)
    (out / (label + ".stdout")).write_bytes(result.stdout)
    (out / (label + ".stderr")).write_bytes(result.stderr)
    if result.returncode != expected:
        raise ValueError(f"{label} exited {result.returncode}, expected {expected}; logs in {out}")
    return result.stdout


def main():
    programs = {name: shutil.which(name) for name in ("mkifs", "dumpifs")}
    missing = [name for name, path in programs.items() if not path]
    if missing:
        print("SDK verification unavailable. Missing on PATH: " + ", ".join(missing), file=sys.stderr)
        return 2
    parent = ROOT / "sdk-runs"
    parent.mkdir(exist_ok=True)
    out = Path(mkdtemp(prefix="run-", dir=parent))
    hashes = {}
    for name in ("baseline", "candidate"):
        image = out / (name + ".ifs")
        run(out, name + "-build", [programs["mkifs"], "-nn", "examples/" + name + ".build", image])
        listing = run(out, name + "-dump", [programs["dumpifs"], image])
        (out / (name + ".dump")).write_bytes(listing)
        hashes[name] = hashlib.sha256(image.read_bytes()).hexdigest()
    cli = [sys.executable, ROOT / "ifstrace.py", "check"]
    policy = ["--policy", "examples/lab-policy.json"]
    lookup = ["--images", out / "baseline.ifs", out / "candidate.ifs"]
    run(out, "baseline-review", cli + ["examples/baseline.build", *policy, "--images",
                                      out / "baseline.ifs", out / "baseline.ifs"])
    raw = run(out, "candidate-review", cli + ["examples/candidate.build", "--baseline", "examples/baseline.build",
              *policy, *lookup, "--html", out / "review.html", "--json"], expected=1)
    results = Counter(f["code"] for f in json.loads(raw)["findings"] if f["level"] == "error")
    if results != {"REQUIRED_PATH": 2, "REQUIRED_LAUNCH": 1}:
        raise ValueError(f"unexpected policy results: {results}; inspect {out}")
    record = {"completed_utc": datetime.now(timezone.utc).isoformat(), "tools": programs,
              "QNX_TARGET": os.environ.get("QNX_TARGET"), "image_sha256": hashes,
              "scope": "mkifs build and dumpifs inventory; target boot not exercised"}
    (out / "run.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    print(f"PASS: independent SDK build and inventory evidence in {out}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"SDK verification failed: {exc}")
