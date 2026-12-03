"""Optional ONLINE step for running the extended judge replay against pinned publisher data."""
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

import replay_qnx
import verify_rpi5
from verify_docs import Blocks

ROOT = Path(__file__).resolve().parent
PROMPT = b"x86_64 $ readelf -d ./helloworld | grep NEED\n"
PIN = "4ab2532eff03faa759959417ec5b7bcc4239a4e45b77e256ea120292963c6917"
LOCAL = Path("evidence/finalist/local/helloworld.readelf")


def checked_dynamic():
    raw = (ROOT / LOCAL).read_bytes()
    if sha256(PROMPT + raw).hexdigest() != PIN:
        raise ValueError("QNX readelf capture differs from pinned publisher text")
    return raw


if __name__ == "__main__":
    verify_rpi5.replay(False)
    replay_qnx.capture_inputs(False)
    if not (ROOT / LOCAL).exists():
        parser = Blocks()
        with urlopen(replay_qnx.ARTICLE, timeout=30) as response:
            parser.feed(response.read().decode("utf-8"))
        sample = next((b.encode() for b in parser.blocks if sha256(b.encode()).hexdigest() == PIN), None)
        if sample is None or not sample.startswith(PROMPT):
            raise SystemExit("QNX readelf capture has changed")
        (ROOT / LOCAL).parent.mkdir(parents=True, exist_ok=True)
        (ROOT / LOCAL).write_bytes(sample[len(PROMPT):])
    checked_dynamic()
    print("Verified QNX readelf block", PIN)
