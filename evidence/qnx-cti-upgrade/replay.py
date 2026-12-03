"""Replay a published Raspberry Pi 4 camera configuration migration with IFS Trace."""
from hashlib import sha256
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from tempfile import mkdtemp


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OLD = "8.0.2/snippets/system_files.custom.camera_demo"
NEW = "8.0.3r1/snippets/rpi4/system_files.custom.camera_demo.rpi4"
OLD_START = "8.0.2/snippets/post_start.custom"
NEW_START = "8.0.3r1/snippets/rpi4/post_start.~30.sensor_framework"
PINS = {
    OLD: "bb770b63d7cc5a7e7f8f62ee277bd9bf3bbfec186efe8bfa3342b5f2783f1584",
    NEW: "361405bc829805f8f7b7c5ae2f2fc3e3e9e64b9589ae02d1fc336fc54cf6d8cb",
    OLD_START: "ee4b15e14f07af671cea3b147385bdb58d468ebe94d6a3f2e56dbb8f1d3b4fa5",
    NEW_START: "9f47d0524867541ebe3406f142504110c6f4fcb4875db4660cd5622f09fe9ad9",
    "LICENSE": "0e9e3647037b8868916e8dbd6ad06d123996d9a7b658f0f91baa688c333f925c",
}


def destination(folder, declaration, decl_line, startup, start_line):
    def line(path, number):
        return (folder / path).read_text(encoding="utf-8").splitlines()[number-1]

    entry = line(declaration, decl_line).split("]", 1)[1].strip().split("=", 1)[0]
    args = shlex.split(line(startup, start_line))
    if args[0] != "sensor" or args[args.index("-c") + 1] != "/system/" + entry:
        raise ValueError("The selected sensor command and packaging declaration disagree")
    print(f"{declaration}:{decl_line} -> /system/{entry}", flush=True)
    print(f"{startup}:{start_line} -> {shlex.join(args)}", flush=True)
    return "/" + entry


def main():
    runs = ROOT / "judge-runs"
    runs.mkdir(exist_ok=True)
    work = Path(mkdtemp(prefix="cti-upgrade-", dir=runs))
    print("Fresh replay directory:", work, flush=True)
    for name, digest in PINS.items():
        source = HERE / "upstream" / name
        if sha256(source.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Upstream hash mismatch: {name}")
        target = work / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)

    old_path = destination(work, OLD, 5, OLD_START, 100)
    new_path = destination(work, NEW, 58, NEW_START, 29)
    for label, path in [("legacy", old_path), ("current", new_path)]:
        (work / f"{label}.json").write_text(json.dumps({"required_paths": [path]}), encoding="utf-8")
    for name, candidate, policy, expected in [
        ("original-contract", OLD, "legacy", 0),
        ("ordinary-upgrade", NEW, None, 0),
        ("retained-old-path", NEW, "legacy", 1),
        ("updated-contract", NEW, "current", 0),
    ]:
        args = ["check", candidate, "--baseline", OLD, "--declarations-only", "--json", "--html", name+".html"]
        if policy:
            args.extend(["--policy", policy+".json"])
        result = subprocess.run([sys.executable, "-B", str(ROOT/"ifstrace.py"), *args], cwd=work,
                                stdout=subprocess.PIPE, check=False)
        (work / (name+".result.json")).write_bytes(result.stdout)
        print(f"{name}: exit {result.returncode} | ifstrace.py {' '.join(args)}", flush=True)
        if result.returncode != expected:
            raise ValueError("Unexpected CLI exit code")
        findings = json.loads(result.stdout)["findings"]
        if [f["code"] for f in findings] != (["REQUIRED_PATH"] if expected else []):
            raise ValueError(f"Unexpected findings: {findings}")
        if findings:
            finding = findings[0]
            refs = [(r["file"], r["line"]) for r in finding["refs"]]
            if refs != [(OLD, 5), (NEW, 58)] or new_path not in finding["message"]:
                raise ValueError("Missing relocation evidence")
            print(finding["message"], flush=True)
    print("Open", work / "retained-old-path.html")


if __name__ == "__main__":
    main()
