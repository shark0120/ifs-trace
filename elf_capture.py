"""Print NEEDED and SONAME evidence directly from an ELF object's program headers."""
import argparse
from hashlib import sha256
from pathlib import Path
import struct
import sys


def capture(raw):
    if len(raw) < 16 or raw[:4] != b"\x7fELF" or raw[4] not in (1, 2) or raw[5] not in (1, 2):
        raise ValueError("unsupported ELF identity")
    wide = raw[4] == 2
    endian = "<" if raw[5] == 1 else ">"
    def unpack(fmt, offset):
        fmt = endian + fmt
        if offset < 0 or offset + struct.calcsize(fmt) > len(raw):
            raise ValueError("truncated ELF structure")
        return struct.unpack_from(fmt, raw, offset)
    header = unpack("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH", 16)
    phoff, entsize, count = header[4], header[8], header[9]
    fmt = "IIQQQQQQ" if wide else "IIIIIIII"
    if count == 65535 or entsize < struct.calcsize(endian + fmt) or phoff + count * entsize > len(raw):
        raise ValueError("unsupported or truncated program header table")
    loads, dynamic = [], None
    for i in range(count):
        ph = unpack(fmt, phoff + i * entsize)
        kind = ph[0]
        off, addr, length = (ph[2], ph[3], ph[5]) if wide else (ph[1], ph[2], ph[4])
        if kind in (1, 2) and off + length > len(raw):
            raise ValueError("truncated ELF segment")
        if kind == 1:
            loads.append((addr, length, off))
        if kind == 2:
            if dynamic is not None:
                raise ValueError("duplicate PT_DYNAMIC")
            dynamic = off, length
    if dynamic is None:
        raise ValueError("no PT_DYNAMIC segment")
    start, size = dynamic
    stride = 16 if wide else 8
    strings, strsize, tags = None, None, []
    for offset in range(start, start + size - stride + 1, stride):
        tag, value = unpack("QQ" if wide else "II", offset)
        if tag == 0:
            break
        if tag == 5:
            strings = value
        elif tag == 10:
            strsize = value
        elif tag in (1, 14):
            tags.append((tag, value))
    else:
        raise ValueError("unterminated PT_DYNAMIC")
    table = b""
    if tags:
        if strings is None or strsize is None:
            raise ValueError("missing dynamic string table")
        for address, length, off in loads:
            delta = strings - address
            if delta >= 0 and delta + strsize <= length:
                table = raw[off + delta:off + delta + strsize]
                break
        else:
            raise ValueError("string table outside file-backed load segments")
    result = ["# IFS Trace · ELF SHA-256 " + sha256(raw).hexdigest()]
    for tag, index in tags:
        end = table.find(b"\0", index) if index < len(table) else -1
        if end <= index:
            raise ValueError("invalid dynamic string offset or terminator")
        value = table[index:end].decode("utf-8")
        if not value.isprintable() or "]" in value:
            raise ValueError("unsupported dynamic string")
        name = "(NEEDED) Shared library" if tag == 1 else "(SONAME) Library soname"
        result.append(f"0x{tag:x} {name}: [{value}]")
    return "\n".join([*result, "0x0 (NULL) 0", ""])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--out", type=Path, help="write UTF-8 evidence to a new file")
    args = parser.parse_args()
    try:
        data = capture(args.elf.read_bytes())
        if args.out:
            with args.out.open("x", encoding="utf-8", newline="\n") as file:
                file.write(data)
        else:
            sys.stdout.buffer.write(data.encode("utf-8"))
    except (ValueError, OSError) as exc:
        sys.exit(str(exc))
