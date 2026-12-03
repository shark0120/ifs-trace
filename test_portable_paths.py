from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import unquote

from ifs_audit import repair_action
from ifstrace import html_report, report_target


class PortablePaths(unittest.TestCase):
    def test_report_link_escapes_literal_delimiters(self):
        with TemporaryDirectory() as folder:
            base = Path(folder)
            text = base / "資料 #50% &.dump"
            relative, href = report_target(text, base/"results"/"report.html")
            self.assertEqual(relative,"../資料 #50% &.dump")
            self.assertEqual(unquote(href),relative)
            self.assertNotIn("#",href)
            self.assertNotIn(" ",href)

    def test_relocated_html_does_not_embed_the_generator_command(self):
        with TemporaryDirectory() as folder:
            base = Path(folder)
            candidate = base/"kit's file.build"
            action = repair_action(candidate,"0"*64,["--attribute","uid=0"],"note")
            self.assertIn("kit''s file.build",action["command"])
            self.assertEqual(Path("ifs_fix.py").resolve().as_posix(),action["helper"])
            data = {"notes":[], "findings":[{"level":"error","code":"UID_CHANGED","message":"drift",
                                            "refs":[], "repair":action}]}
            html = html_report(data,{},base/"report.html")
            self.assertIn('data-candidate="kit%27s%20file.build"',html)
            self.assertNotIn(base.as_posix(),html)
