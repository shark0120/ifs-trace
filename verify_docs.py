"""Optional online conformance checks. Only public QNX manuals are fetched."""
from hashlib import sha256
from html.parser import HTMLParser
from urllib.request import urlopen

from ifs_model import parse_build, parse_listing


class Blocks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.blocks = []
        self.active = False

    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.active = True
            self.blocks.append("")

    def handle_endtag(self, tag):
        if tag == "pre":
            self.active = False

    def handle_data(self, text):
        if self.active:
            self.blocks[-1] += text


def sample(page, prefix):
    url = "https://www.qnx.com/developers/docs/8.0/" + page
    parser = Blocks()
    with urlopen(url, timeout=30) as response:
        parser.feed(response.read().decode("utf-8"))
    block = next((b for b in parser.blocks if b.lstrip().startswith(prefix)), None)
    if block is None:
        raise ValueError(f"sample no longer found: {url}")
    print(url, "\n  example SHA-256", sha256(block.encode()).hexdigest())
    return block


def expect(condition, message):
    if not condition:
        raise ValueError(message)
    print("  PASS", message)


if __name__ == "__main__":
    data = sample("com.qnx.doc.neutrino.utilities/topic/m/mkifs.html", "[virtual=x86_64,bios] .bootstrap = {")
    model = parse_build(data, "mkifs manual example")
    expect(not model.findings and model.boot[0][0] == "startup-x86" and model.boot[-1][0] == "procnto-smp-instr",
           "x86_64 example recognizes startup and kernel order")
    expect("/usr/lib/ldqnx-64.so.2" in model.entries and "esh" in model.launches,
           "x86_64 example retains the absolute loader path and modified shell launch")

    data = sample("com.qnx.doc.neutrino.building/topic/buildfiles/nto_bootstrap.html", "[image=0x80200000]")
    model = parse_build(data, "AArch64 bootstrap example")
    expect(not model.findings and model.boot[0][0] == "startup-honeycomb_lx2" and model.boot[-1][0] == "procnto-smp-instr",
           "AArch64 bootstrap ignores environment-only lines between startup and kernel")

    data = sample("com.qnx.doc.neutrino.building/topic/os_images/image_build.html", "Offset")
    image = parse_listing(data, "building manual example")
    expect(len(image.entries) == 11 and image.entries["/proc/boot/.script"].size == 128
           and image.entries["/dev/console"].link == "/dev/ser1",
           "guide table has 11 filesystem entries, a 128-byte startup script and a console symlink")

    data = sample("com.qnx.doc.neutrino.utilities/topic/d/dumpifs.html", "$ dumpifs shell.ifs")
    image = parse_listing(data.split("\n", 1)[1], "utility manual example")
    expect(len(image.entries) == 8 and image.entries["/proc/boot/.script"].size == 92,
           "utility table has 8 filesystem entries and a 92-byte startup script")
