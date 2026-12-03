"""Offline judge replay. Inputs and outputs are rooted at the extracted kit."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import mkdtemp

from elf_capture import capture
from ifs_model import read_text


def call(args, expected=0):
    cmd = [sys.executable, "-B", *map(str, args)]
    run = subprocess.run(cmd, capture_output=True)
    if run.returncode != expected:
        raise ValueError(f"{subprocess.list2cmdline(cmd)} exited {run.returncode}: "
                         + (run.stderr or run.stdout).decode(errors="replace"))
    return run


def check_case(output, name, args, codes, expected):
    command = ["ifstrace.py", *args, "--json", "--html", output / f"{name}.html"]
    run = call(command, expected)
    data = json.loads(run.stdout)
    seen = Counter(f["code"] for f in data["findings"])
    if seen != Counter(codes):
        raise ValueError(f"{name}: expected {codes}, got {dict(seen)}")
    # Keep the CLI's actual output and process status alongside its HTML report.
    (output / f"{name}.result.json").write_bytes(run.stdout)
    with (output / "results.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps({"case": name, "exit_code": run.returncode,
                              "report": name + ".html", "json": name + ".result.json"}) + "\n")
    print(f"PASS {name} | exit {expected} | {dict(seen) or 'no findings'}")
    return data


def mutate(source, destination, anchor, replacement):
    lines = read_text(source).splitlines(keepends=True)
    match = [i for i, line in enumerate(lines) if anchor in line]
    if len(match) != 1:
        raise ValueError(f"mutation anchor is not unique in {source}")
    n = match[0]
    lines[n] = lines[n].replace(anchor, replacement)
    destination.write_bytes("".join(lines).encode())
    return n + 1


def run(official):
    parent = Path("judge-runs")
    parent.mkdir(exist_ok=True)
    out = Path(mkdtemp(dir=parent, prefix="replay-")).resolve().relative_to(Path.cwd())
    compact = Path("examples/finalist")
    bsp, table = compact / "board.build", compact / "remount.dump"
    metadata = compact / "elf-map.json"
    config_line = "[perms=0644 uid=0]"
    uid_line = "[perms=4755 uid=0] /bin/login"
    if official:
        import verify_rpi5
        from replay_qnx import capture_inputs
        from prepare_finalist import checked_dynamic
        bsp = verify_rpi5.LOCAL / "rpi5.build"
        if sha256(bsp.read_bytes()).hexdigest() != verify_rpi5.DIGEST:
            raise ValueError("official BSP digest mismatch")
        table = capture_inputs(True)[0][1]
        (out / "hello.dynamic").write_bytes(checked_dynamic())
        metadata = out / "elf-map.json"
        metadata.write_text(json.dumps({"search_dirs":["/tickletrunk"], "objects":{
            "/tickletrunk/helloworld":{"readelf":"hello.dynamic"}}}), encoding="utf-8")
        config_line = "[uid=0 gid=0 perms=0644] /etc/passwd"
        uid_line = "[uid=0 gid=0 perms=4755] /bin/login"
    print("QNX inputs:", "hash-verified publisher text" if official else "compact reconstructed facts (illustrative layout)")
    options = ["--declarations-only", "--baseline", bsp]
    check_case(out, "clean-bsp", ["check", bsp, *options], [], 0)
    for name, anchor, edit, codes in [
            ("public-write", config_line, config_line.replace("0644", "0666"), ["MODE_CHANGED"]),
            ("setuid-owner", uid_line, uid_line.replace("uid=0", "uid=27"), ["UID_CHANGED"]),
            ("review", config_line, config_line.replace("uid=0","uid=27").replace("0644","0666"),
             ["UID_CHANGED","MODE_CHANGED"])]:
        candidate = out / (name + ".build")
        line = mutate(bsp, candidate, anchor, edit)
        data = check_case(out, name, ["check", candidate, *options], codes, 1)
        if not all(f["refs"][-1]["line"] == line for f in data["findings"]):
            raise ValueError(f"{name}: unexpected declaration reference")
    check_case(out, "clean-elf", ["diff","--listings",table,table,"--elf-map",metadata], [], 0)
    candidate = out / "no-gcc.dump"
    rows = read_text(table).splitlines(keepends=True)
    i, = [n for n, row in enumerate(rows) if row.strip().endswith("---- libgcc_s.so.1")]
    rows[i] = "\n"
    candidate.write_bytes("".join(rows).encode())
    codes = ["IMAGE_REMOVED", "ELF_NEEDED_MISSING"] + (["LINK_TARGET_LOST"] if official else [])
    check_case(out, "missing-needed", ["diff","--listings",table,candidate,"--elf-map",metadata], codes, 1)
    # SONAME evidence here comes from real, deliberately small Linux shared objects.
    lab = Path("examples/elf-lab")
    (out / "consumer.dynamic").write_text(capture((lab / "report.elf").read_bytes()), encoding="utf-8")
    for name, filename, codes in [
        ("clean-soname", "provider", []),
        ("missing-soname", "unnamed", ["ELF_SONAME_CONTRACT"]),
        ("different-soname", "other", ["ELF_SONAME_CONTRACT", "ELF_SONAME_MISMATCH"])]:
        capture_name = filename + ".dynamic"
        (out / capture_name).write_text(capture((lab / (filename + ".elf")).read_bytes()), encoding="utf-8")
        spec = json.loads(read_text(lab / "map.json"))
        spec["objects"]["/lab/libstatus.so.1"]["readelf"] = capture_name
        manifest = out / (name + ".json")
        manifest.write_text(json.dumps(spec), encoding="utf-8")
        check_case(out, name, ["check",lab/"build.build","--declarations-only","--elf-map",manifest], codes, int(bool(codes)))
    # Same executable and captured providers; change only the lookup alias in a lab inventory.
    layout = lab / "lookup.dump"
    redirected = out / "redirected.dump"
    mutate(layout, redirected, "libstatus.so.1 -> good", "libstatus.so.1 -> other")
    provider_map = out / "lookup-map.json"
    provider_map.write_text(json.dumps({"search_dirs":["/lab"],"objects":{
        "/lab/report.so":{"readelf":"consumer.dynamic"},
        "/lab/good":{"readelf":"provider.dynamic"}, "/lab/other":{"readelf":"other.dynamic"}}}), encoding="utf-8")
    for name, candidate, codes in [("lookup-control",layout,[]),
            ("lookup-redirected",redirected,["IMAGE_CHANGED","ELF_SONAME_MISMATCH"])]:
        check_case(out,name,["diff","--listings",layout,candidate,"--fixture","--elf-map",provider_map],codes,0)
    suite = call(["-m","unittest","discover","-q"])
    print(suite.stderr.decode().strip())
    print("Open", (out / "review.html").resolve())
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--official", action="store_true", help="require locally cached and hash-verified full publisher sources")
    try:
        options = parser.parse_args()
        os.chdir(Path(__file__).resolve().parent)
        if sys.platform == "win32" and not sys.stdout.isatty():
            sys.stdout.reconfigure(encoding="utf-8")
        run(options.official)
    except (OSError, ValueError) as exc:
        sys.exit(f"Replay failed: {exc}")
