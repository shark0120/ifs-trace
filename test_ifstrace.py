from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ifs_model import parse_build, parse_listing, read_text
from ifstrace import compare, html_report, main


EX = Path("examples")


def invoke(argv):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class Checks(unittest.TestCase):
    def test_baseline(self):
        code, out, _ = invoke(["check", str(EX / "baseline.build"), "--policy", str(EX / "lab-policy.json"), "--json"])
        self.assertEqual((code, json.loads(out)["findings"]), (0, []))

    def test_candidate_with_inventory(self):
        code, out, _ = invoke(["check", "examples/candidate.build", "--policy", "examples/lab-policy.json",
            "--baseline", "examples/baseline.build", "--listings", "examples/baseline.dump", "examples/candidate.dump",
            "--fixture", "--json"])
        report = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(len(report["findings"]), 8)
        launches = next(f for f in report["findings"] if f["code"] == "REQUIRED_LAUNCH")
        self.assertEqual([(r["file"], r["line"]) for r in launches["refs"]],
                         [("examples/baseline.build", 8), ("examples/candidate.build", 6)])

    def test_prefix_is_scoped_and_inline_is_opaque(self):
        build = '[prefix=lib]\na = {\n# comment kept as data\n[+script] unrelated = x\n}\n[prefix=tmp] b\nc\n'
        self.assertEqual(set(parse_build(build, "x").entries), {"/lib/a", "/tmp/b", "/lib/c"})

    def test_external_and_environment(self):
        build = '[+script] run = {\nPATH=/a\nwaitfor /dev/ser1\n[+external] waitfor /tmp\nFOO=x /bin/start &\n}'
        self.assertEqual(set(parse_build(build, "x").launches), {"waitfor", "/bin/start"})

    def test_boot_order(self):
        build = "[virtual=x86_64,bios] boot={\nprocnto-smp-instr\nstartup-x86\n}"
        self.assertEqual([(f.code, f.refs[0].line) for f in parse_build(build, "x").findings],
                         [("BOOT_START", 2), ("BOOT_KERNEL", 3)])

    def test_continued_launch_points_to_executable_line(self):
        build = "[+script] run = {\nFOO=value " + chr(92) + "\n /bin/start\n}"
        self.assertEqual(parse_build(build, "x").launches["/bin/start"][0].line, 3)

    def test_policy_escalates_optional_source_without_inventory(self):
        code, out, _ = invoke(["check", "examples/candidate.build", "--policy", "examples/lab-policy.json", "--json"])
        findings = json.loads(out)["findings"]
        self.assertEqual(code, 1)
        self.assertTrue(any(f["code"] == "REQUIRED_PATH" and "host source is missing" in f["message"] for f in findings))

    def test_search_and_optional(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "foo").touch()
            build = "foo\n[+optional] bar\nbaz"
            model = parse_build(build, "x", root, [root])
            self.assertEqual([(f.level, f.refs[0].line) for f in model.findings], [("warning", 2), ("error", 3)])

    def test_nonroot_inventory(self):
        data = "Offset Size Name\n40 42 Image-header mountpoint=/ifs\n---- 3 bin/x -> ../y\nChecksums: image=0x1 startup=0x2"
        item = parse_listing(data, "x").entries["/ifs/bin/x"]
        self.assertEqual((item.size, item.link, item.ref.line), (3, "../y", 3))

    def test_partial_or_invalid_listing(self):
        for table in ["", "Offset Size Name\n0 80 bin/x", "Offset Size Name\nnonsense\nChecksums: image=0x0 startup=0x0"]:
            with self.subTest(table=table), self.assertRaises(ValueError):
                parse_listing(table, "x")

    def test_four_column_trailer(self):
        rows = ["Offset Size Entry Name", "0 5c ---- Image-header mountpoint=/lab",
                "100 10 0200 bin/worker", "---- 6 ---- short -> worker", "110 44 ---- Image-trailer"]
        listing = parse_listing("\n".join(rows), "published")
        self.assertEqual(set(listing.entries), {"/lab/bin/worker", "/lab/short"})
        self.assertEqual((listing.entries["/lab/bin/worker"].size, listing.entries["/lab/bin/worker"].ref.line),
                         (16, 3))
        self.assertEqual(listing.entries["/lab/short"].link, "worker")
        self.assertFalse(listing.checksum)
        for bad in [rows[:-1], rows + [rows[2]], rows[:2] + ["100 8 bad.entry bin/w", rows[-1]]]:
            with self.subTest(rows=bad), self.assertRaises(ValueError):
                parse_listing("\n".join(bad), "published")

    def test_absent_checksum_is_not_a_change(self):
        old = parse_listing("Offset Size Name\n0 10 file\nChecksums: image=0x1 startup=0x0", "a")
        new = parse_listing("Offset Size Entry Name\n0 10 ---- file\n10 44 ---- Image-trailer", "b")
        self.assertEqual(compare(old, new, None, None), [])

    def test_literal_shell_file_operands(self):
        snippet = '\n'.join(['[+script] init={', 'A=1 /bin/ksh -- "/boot/init one" arg &',
            'ksh -c "echo /boot/not-a-file"', 'sh -s /etc/argument', 'sh "$SCRIPT"',
            'echo /boot/not-a-file', 'ksh /boot/real /boot/only-an-argument', '}'])
        model = parse_build(snippet, "example")
        self.assertEqual({p: refs[0].line for p, refs in model.scripts.items()},
                         {"/boot/init one": 2, "/boot/real": 7})

    def test_continued_operand_points_to_its_own_line(self):
        model = parse_build('[+script] init={\nksh ' + chr(92) + '\n "/boot/spaced name"\n}', "x")
        self.assertEqual(model.scripts["/boot/spaced name"][0].line, 3)
        self.assertEqual(model.launches["ksh"][0].line, 2)

    def test_required_script_uses_actual_inventory(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            build, dump, policy = [base / name for name in ("lab.build", "image.dump", "policy.json")]
            build.write_text("[+script] init = {\n sh /boot/setup\n}\n/boot/setup = {\nexit 0\n}")
            policy.write_text('{"required_scripts":["/boot/setup"]}')
            for row, code in [("---- ---- boot/setup", "SHELL_SCRIPT_TYPE"),
                              ("10 2 boot/moved", "REQUIRED_PATH"), ("10 2 boot/setup", None)]:
                with self.subTest(row=row):
                    dump.write_text("Offset Size Name\n" + row + "\nChecksums: image=0x1 startup=0x2")
                    rc, out, _ = invoke(["check", str(build), "--policy", str(policy),
                                         "--listings", str(dump), str(dump), "--json"])
                    self.assertEqual(rc, int(bool(code)))
                    findings = json.loads(out)["findings"]
                    self.assertEqual([f["code"] for f in findings], [code] if code else [])
                    if code:
                        self.assertEqual(findings[0]["refs"][0]["line"], 2)

    def test_shell_script_move_and_removed_call(self):
        root = "evidence/qnx-rpi5/"
        for name, code, line in [("renamed", "SHELL_SCRIPT_PATH", 2),
                                 ("unlaunched", "SHELL_SCRIPT_LAUNCH_REMOVED", 2)]:
            with self.subTest(name=name):
                status, out, _ = invoke(["check", root + name + ".build", "--baseline", root + "baseline.build", "--json"])
                self.assertEqual(status, 0)
                finding, = json.loads(out)["findings"]
                self.assertEqual((finding["code"], finding["refs"][0]["line"]), (code, line))

    def test_declaration_mode_and_sdk_source_scope(self):
        text = '[+keeplinked]\n[type=dir dperms=0755] /etc\n/etc/demo=${QNX_TARGET}/etc/demo'
        model = parse_build(text, "x", Path("."))
        self.assertIn("/etc/demo", model.entries)
        self.assertEqual((model.sdk_sources, model.findings), (1, []))
        with self.assertRaises(ValueError):
            parse_build('/${QNX_TARGET}/demo=demo', "x")
        status, out, _ = invoke(["check", "examples/candidate.build", "--declarations-only", "--json"])
        self.assertEqual(status, 0)
        data = json.loads(out)
        self.assertNotIn("HOST_MISSING", [f["code"] for f in data["findings"]])
        self.assertTrue(any("Host source availability was not checked" in note for note in data["notes"]))

    def test_unsupported_buildfile_is_localized(self):
        for expression in ["[+include] other", "[prefix='/unclosed] a", "a = {", "[type=link] x"]:
            with self.subTest(expression=expression), self.assertRaisesRegex(ValueError, "x:2:"):
                parse_build("# heading\n" + expression, "x")

    def test_checksum_change_with_identical_sizes(self):
        old = read_text(EX / "baseline.dump")
        new = old.replace("0xaabbccdd", "0xaabbccde")
        delta = compare(parse_listing(old, "a"), parse_listing(new, "b"), None, None)
        self.assertEqual([f.code for f in delta], ["IMAGE_CHECKSUM"])

    def test_changed_symlink_equal_length(self):
        base = "Offset Size Name\n---- 2 bin/path -> /a\nChecksums: image=0x1 startup=0x2"
        a = parse_listing(base, "a")
        b = parse_listing(base.replace("-> /a", "-> /b"), "b")
        self.assertEqual(compare(a, b, None, None)[0].code, "IMAGE_CHANGED")

    def test_html_escaping(self):
        self.assertIn("&lt;script&gt;", html_report({"notes": ["<script>"], "findings": []}))

    def test_utf16_windows_listing(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "powershell.dump"
            p.write_bytes(read_text(EX / "baseline.dump").encode("utf-16"))
            self.assertEqual(len(parse_listing(read_text(p), "x").entries), 6)

    def test_unsupported_input_exit(self):
        code, _, err = invoke(["diff", "--listings", "examples/candidate.build", "examples/candidate.dump"])
        self.assertEqual(code, 2)
        self.assertIn("candidate.build:1:", err)

    def test_refuses_report_over_input(self):
        code, _, err = invoke(["check", "examples/baseline.build", "--html", "examples/baseline.build"])
        self.assertEqual(code, 2)
        self.assertIn("separate output", err)


if __name__ == "__main__":
    unittest.main()
