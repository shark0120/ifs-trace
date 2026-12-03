from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import ifstrace


ROOT = Path(__file__).resolve().parent
DEMOS = ROOT/"evidence/app-config"
SOURCES = ROOT/"evidence/qnx-cti-upgrade/upstream/8.0.3r1/snippets"
COMMON = SOURCES/"common/system_files.custom.camera_demo"
BOARD = SOURCES/"rpi4/system_files.custom.camera_demo.rpi4"
SCRIPT = BOARD.with_name("post_start.~30.sensor_framework")
CONFLICT = DEMOS/"sensor-config.override"


def run(files, *options):
    args = ["partition", *map(str, files), "--app-config", str(SCRIPT), "29", "sensor:-c", "/system",
            "--require-file", "/bin/sensor", "--require-app-config-evidence", "--json", *map(str, options)]
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = ifstrace.main(args)
    return code, json.loads(out.getvalue()) if code != 2 else err.getvalue()


class PartitionLookupTests(unittest.TestCase):
    def test_published_sources_and_unrelated_duplicate(self):
        self.assertEqual(sha256(COMMON.read_bytes()).hexdigest(), "a13210fa843712ab01d72d0b052fed0b87b6d228dfbea10029646924f87b2349")
        for files in [(COMMON, BOARD), (BOARD, COMMON)]:
            code, report = run(files)
            self.assertEqual((code, report["findings"]), (0, []))
            self.assertEqual(report["app_config"]["refs"], [
                {"file": SCRIPT.as_posix(), "line": 29}, {"file": BOARD.as_posix(), "line": 58}])
            self.assertEqual(report["partition_files_verified"][0]["refs"], [{"file": COMMON.as_posix(), "line": 2}])
            self.assertTrue(any(":109" in n and ":173" in n for n in report["notes"]))

    def test_omitted_vs_nonexistent_input(self):
        for files, finding in [([BOARD], "PARTITION_FILE_MISSING"), ([COMMON], "APP_CONFIG_MISSING")]:
            code, report = run(files)
            self.assertEqual((code, [f["code"] for f in report["findings"]]), (1, [finding]))
        self.assertEqual(run([BOARD, BOARD.with_name("not-a-file")])[0], 2)

    def test_duplicate_operand_has_both_lines_in_either_order(self):
        for files in [(COMMON, BOARD, CONFLICT), (CONFLICT, COMMON, BOARD)]:
            code, report = run(files)
            self.assertEqual((code, report["app_config"]["code"]), (3, "APP_CONFIG_UNKNOWN"))
            self.assertEqual({(r["file"],r["line"]) for r in report["app_config"]["refs"]},
                             {(SCRIPT.as_posix(),29), (BOARD.as_posix(),58), (CONFLICT.as_posix(),2)})

    def test_duplicate_required_file_and_staging_name(self):
        code, report = run([COMMON,BOARD], "--require-file", "/lib/dll/mmedia/mp2ts_parser.so")
        self.assertEqual((code, report["findings"][0]["code"]), (1, "PARTITION_FILE_UNRESOLVED"))
        self.assertEqual([r["line"] for r in report["findings"][0]["refs"]], [109,173])
        with TemporaryDirectory() as temp:
            copy = Path(temp)/BOARD.name
            copy.write_text("# a competing same-named staging input\n", encoding="utf-8")
            code, message = run([BOARD,copy])
            self.assertEqual(code, 2)
            self.assertIn("share a filename", message)

    def test_stateful_fragment_and_overwrite_are_rejected(self):
        with TemporaryDirectory() as temp:
            local = Path(temp)/"stateful"
            local.write_text("[prefix=usr]\nfile=host\n", encoding="utf-8")
            self.assertEqual(run([COMMON,local])[0], 2)
            local.write_text("# safe local input\n", encoding="utf-8")
            self.assertEqual(run([COMMON,BOARD,local], "--html", local)[0], 2)
            self.assertEqual(local.read_text(encoding="utf-8"), "# safe local input\n")
