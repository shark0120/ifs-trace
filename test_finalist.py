from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys
import unittest

from elf_capture import capture
from ifs_audit import dynamic_tags, elf_findings, permission_changes, read_map
from ifs_fix import repaired_text
from ifs_model import Entry, Ref, parse_build
from ifstrace import html_report
from test_ifstrace import invoke


LAB = Path("examples/elf-lab")


class FinalistChecks(unittest.TestCase):
    def test_compiled_objects_against_gnu_readelf(self):
        record = Path("evidence/finalist/gnu-readelf.txt").read_text()
        for name in ["report", "provider", "other", "unnamed"]:
            data = capture((LAB / (name + ".elf")).read_bytes()).splitlines()[1:]
            segment = record.split(name + ".elf\n", 1)[1].split(".elf\n")[0]
            expected = [line.strip().split(None, 1)[1] for line in segment.splitlines()
                        if line.strip().startswith("0x")]
            self.assertEqual([" ".join(s.split()[1:]) for s in data],
                             [" ".join(s.split()).replace("(NULL) 0x0", "(NULL) 0") for s in expected])

    def test_invalid_elf(self):
        original = (LAB / "report.elf").read_bytes()
        for raw in [b"hello", original[:32], original[:160], original[:4] + b"\xff" + original[5:]]:
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                capture(raw)

    def test_filtered_capture_is_not_proof_of_absence(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "dynamic"
            path.write_text("0x1 (NEEDED) Shared library: [libb.so]\n0x0 (NULL) 0\n")
            tags = dynamic_tags(path)
            self.assertIsNone(tags.complete_ref)
            inv = {p: Entry(Ref("listing", i)) for i, p in enumerate(["/lib/a","/lib/libb.so"], 1)}
            findings = elf_findings((["/lib"], {"/lib/a": tags}, {"/lib/a":"liba.so"}, []), inv, None, None)
            self.assertEqual([(f.code,f.level) for f in findings], [("ELF_SONAME_UNKNOWN","warning")])

    def test_broken_manifest_and_tags(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "map"
            p.write_text('{"search_dirs":["relative"],"objects":{}}')
            with self.assertRaises(ValueError):
                read_map(p)
            for bad in ["", "  0x1 (NEEDED) corrupt", "0x1 (NEEDED) Shared library: [../etc]"]:
                p.write_text(bad)
                with self.assertRaises(ValueError):
                    dynamic_tags(p)

    def test_library_search_order_symlink_and_wrong_directory(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "tags"
            p.write_text(capture((LAB/"other.elf").read_bytes()), encoding="utf-8")
            consumer = dynamic_tags(LAB/"consumer.dynamic")
            other = dynamic_tags(p)
            inv = {path:Entry(Ref("dump",n)) for n,path in enumerate(
                ["/app","/second/libstatus.so.1","/first/libreal","/other/libstatus.so.1"],1)}
            inv["/first/libstatus.so.1"] = Entry(Ref("dump",5),kind="link",link="libreal")
            meta = {"/app":consumer,"/first/libreal":other}
            def codes(dirs):
                return [f.code for f in elf_findings((dirs,meta,{},[]),inv,None,None)]
            self.assertEqual(codes(["/first","/second"]),["ELF_SONAME_MISMATCH"])
            self.assertEqual(codes(["/second","/first"]),[])
            self.assertEqual(codes(["/empty"]),["ELF_NEEDED_MISSING"])

    def test_full_gnu_table_and_absent_soname(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "gnu"
            p.write_text("Dynamic section at offset 0x80 contains 2 entries:\n"
                         " 0x5 (STRTAB) 0x123\n 0x0 (NULL) 0\n")
            self.assertEqual(dynamic_tags(p).complete_ref.line,3)

    def test_build_attribute_refs_and_scoped_fix(self):
        old = parse_build("[uid=0 perms=0644]\n/a=x\n/b=y","before")
        new = parse_build("[uid=27 perms=0666]\n/a=x\n/b=y","after")
        rows = permission_changes(old,new,Path("after"),"hash")
        self.assertEqual([(f.code,f.level) for f in rows[:2]], [("UID_CHANGED","warning"),("MODE_CHANGED","error")])
        self.assertEqual(rows[0].refs[-1].line,2)
        fixed = parse_build(repaired_text("[uid=27 perms=0666]\n/a=x\n/b=y",2,"perms=0644",None),"fixed")
        self.assertEqual((fixed.entries["/a"].mode,fixed.entries["/b"].mode),(0o644,0o666))

    def test_unknown_mode_and_plain_dump(self):
        before = parse_build("[perms=* uid=*] /x=payload","before")
        after = parse_build("[perms=4755 uid=27] /x=payload","after")
        self.assertEqual(permission_changes(before,after,Path("x"),""),[])
        _, out, _ = invoke(["diff","--listings","examples/baseline.dump","examples/baseline.dump","--json"])
        data=json.loads(out)
        self.assertEqual(data["findings"],[])
        self.assertTrue(any("unknown without" in n for n in data["notes"]))
        self.assertTrue(any("modes are unknown" in n for n in data["notes"]))

    def test_directory_mode_and_symlink_mode(self):
        template = "[type=dir dperms={mode}] /home\n[type=link perms={mode}] /alias=/home"
        a = parse_build(template.format(mode="0755"),"a")
        b = parse_build(template.format(mode="0777"),"b")
        f, = permission_changes(a,b,Path("b"),"")
        self.assertIn("dperms=0755", f.repair["command"])

    def test_repair_helper_stale_input_and_overwrite(self):
        from hashlib import sha256
        with TemporaryDirectory() as tmp:
            p = Path(tmp)/"candidate.build"
            p.write_bytes(b"[uid=27 perms=0644] /file=input\n")
            digest = sha256(p.read_bytes()).hexdigest()
            args = [sys.executable,"ifs_fix.py",str(p),"--sha256",digest,"--line","1","--attribute","uid=0"]
            self.assertEqual(subprocess.run(args,capture_output=True).returncode,0)
            self.assertEqual((p.parent/"candidate.repaired.build").read_text(),"[uid=0 perms=0644] /file=input\n")
            self.assertNotEqual(subprocess.run(args,capture_output=True).returncode,0)
            p.write_text("stale")
            self.assertIn(b"changed since",subprocess.run(args,capture_output=True).stderr)

    def test_html_repair_is_text(self):
        report = html_report({"notes":[],"findings":[{"level":"error","code":"DEMO","message":"<x>",
            "refs":[],"repair":{"label":"Copy","command":"</pre><script>bad()</script>","note":"<x>"}}]})
        self.assertIn("&lt;/pre&gt;",report)
        self.assertNotIn("<script>bad()",report)
        self.assertIn('aria-pressed="true"',report)

    def test_library_repair_rechecked_without_mutating_source(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp)/"candidate.build"
            p.write_text("/lab/report.so=report.elf\n")
            mapping = json.loads((LAB/"map.json").read_text())
            del mapping["objects"]["/lab/libstatus.so.1"]
            mapping["objects"]["/lab/report.so"]["readelf"] = str((LAB/"consumer.dynamic").resolve())
            manifest = p.with_suffix(".json")
            manifest.write_text(json.dumps(mapping))
            def audit(build):
                rc, out, _ = invoke(["check",str(build),"--declarations-only","--elf-map",str(manifest),"--json"])
                return rc, json.loads(out)["findings"]
            rc, rows = audit(p)
            self.assertEqual((rc,rows[0]["code"]),(1,"ELF_NEEDED_MISSING"))
            self.assertIn("--library",rows[0]["repair"]["command"])
            from hashlib import sha256
            subprocess.run([sys.executable,"ifs_fix.py",str(p),"--sha256",sha256(p.read_bytes()).hexdigest(),
                            "--library","/lab/libstatus.so.1"],check=True,capture_output=True)
            self.assertEqual(audit(p.with_name("candidate.repaired.build")),(0,[]))
            self.assertNotIn("libstatus",p.read_text())

    def test_no_elf_tags_inferred_from_filename_or_capture_length(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp)/"corrupt.dynamic"
            p.write_text("Dynamic section at offset 0x80 contains 8 entries:\n0x0 (NULL) 0\n")
            self.assertIsNone(dynamic_tags(p).complete_ref)

    def test_elf_check_from_real_cli(self):
        rc, out, _ = invoke(["check",str(LAB/"build.build"),"--declarations-only","--elf-map",str(LAB/"map.json"),"--json"])
        self.assertEqual(rc,0)
        self.assertEqual(json.loads(out)["findings"],[])
