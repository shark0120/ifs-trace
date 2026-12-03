"""Replay two publisher-recorded QNX 8 dumpifs sessions without installing an SDK."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from urllib.request import urlopen

from ifs_model import parse_listing
from ifstrace import html_report
from verify_docs import Blocks


ROOT = Path(__file__).resolve().parent
CACHE = Path("evidence/qnx-ftbu3/local")
ARTICLE = "https://qnx.software/en/blog/2026/qnxe-ftbu-3"
PROMPT = b"x86_64 $ dumpifs ./image.ifs\n"
CAPTURES = {
    "initial.dump": "fb6ce5ad20b704d736861e350005dcb806304734b299876298416afcdbbcb332",
    "remounted.dump": "a42087f9c178fa8967a2b4fc6c7d892a4dd6b4f6482eafccec869a589990b747",
}


def capture_inputs(offline):
    paths = [CACHE / name for name in CAPTURES]
    if offline or all((ROOT / p).is_file() for p in paths):
        payloads = [(ROOT / p).read_bytes() for p in paths]
        origin = "local cache"
    else:
        with urlopen(ARTICLE, timeout=30) as response:
            page = response.read().decode("utf-8")
        blocks = Blocks()
        blocks.feed(page)
        samples = {sha256(raw).hexdigest(): raw for block in blocks.blocks
                   if (raw := block.encode()).startswith(PROMPT)}
        if not all(digest in samples for digest in CAPTURES.values()):
            raise ValueError("published transcripts changed or are missing; review the source before updating pins")
        payloads = [samples[digest][len(PROMPT):] for digest in CAPTURES.values()]
        origin = "public QNX article"
    for path, payload in zip(paths, payloads):
        digest = sha256(PROMPT + payload).hexdigest()
        if digest != CAPTURES[path.name]:
            raise ValueError(f"{path} does not match the pinned publisher transcript")
        print(f"{path.name}  {digest}  ({origin})")
    if origin != "local cache":
        (ROOT / CACHE).mkdir(parents=True, exist_ok=True)
        for path, payload in zip(paths, payloads):
            (ROOT / path).write_bytes(payload)
    return paths, [p.decode("utf-8") for p in payloads]


def replay(offline):
    paths, tables = capture_inputs(offline)
    listings = [parse_listing(table, p.as_posix()) for table, p in zip(tables, paths)]
    old, new = listings
    if ((old.mount, new.mount) != ("/", "/tickletrunk")
            or (len(old.entries), len(new.entries)) != (5, 9)
            or old.entries["/proc/boot/helloworld"].size != 8192
            or new.entries["/tickletrunk/helloworld"].size != 8192):
        raise ValueError("parsed inventory differs from the published case")
    run = subprocess.run([sys.executable, "ifstrace.py", "diff", "--listings", *paths, "--json"],
                         cwd=ROOT, check=True, capture_output=True)
    data = json.loads(run.stdout)
    counts = Counter(f["code"] for f in data["findings"])
    if counts != {"IMAGE_REMOVED": 5, "IMAGE_ADDED": 9}:
        raise ValueError(f"unexpected CLI difference counts: {counts}")
    data["notes"][0] = f"Publisher-recorded listings (verified SHA-256): {paths[0].as_posix()} → {paths[1].as_posix()}."
    data["notes"].append(f"Michael Brown, QNX From the Board Up #3 — Hello, world! | {ARTICLE}")
    data["notes"].append("Both tables are from the author's session. IFS Trace replayed their published text.")
    report = CACHE / "review.html"
    sources = {p.as_posix(): table.splitlines() for p, table in zip(paths, tables)}
    (ROOT / report).write_text(html_report(data, sources), encoding="utf-8")
    print("PASS: 5 paths removed and 9 added across mountpoints / and /tickletrunk.")
    print("helloworld is 8192 bytes in both inventories. Content equality cannot be established from size.")
    print(f"Source: {ARTICLE}\nReport: {report.as_posix()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="require verified local copies; never fetch")
    try:
        replay(parser.parse_args().offline)
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Replay failed: {exc}")
