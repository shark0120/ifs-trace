from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import ifstrace
from ifs_app_config import inspect_config
from ifs_model import parse_build


HERE = Path(__file__).resolve().parent
UPSTREAM = HERE / "evidence/qnx-cti-upgrade/upstream"
OLD = UPSTREAM / "8.0.2/snippets/system_files.custom.camera_demo"
NEW = UPSTREAM / "8.0.3r1/snippets/rpi4/system_files.custom.camera_demo.rpi4"
OLD_START = OLD.with_name("post_start.custom")
NEW_START = NEW.with_name("post_start.~30.sensor_framework")
SPI_BUILD = NEW.with_name("system_files.custom")
SPI_START = NEW.with_name("post_start.~10.hardware")


def check(build, source, line, extra=(), selector="sensor:-c"):
    output = StringIO()
    with redirect_stdout(output), redirect_stderr(StringIO()):
        code = ifstrace.main(["check", str(build), "--declarations-only", "--app-config",
            str(source), str(line), selector, "/system", "--json", *extra])
    return code, json.loads(output.getvalue()) if code != 2 else None


class ApplicationConfigTests(unittest.TestCase):
    def test_published_spi_driver(self):
        self.assertEqual(sha256(SPI_START.read_bytes()).hexdigest(),
                         "c87fd4b79eecf406bf4c8d3574cf8fe06f03cc6bdc334fc67330c35f12a38fc2")
        self.assertEqual(sha256(SPI_BUILD.read_bytes()).hexdigest(),
                         "fc8bafc883aa7f8957afb480c69df32d33111b5494fa94f899735d652837e0ac")
        code, data = check(SPI_BUILD, SPI_START, 19, selector="spi-bcm2711:-c")
        self.assertEqual((code, data["findings"], data["app_config"]["code"]), (0, [], "APP_CONFIG_DECLARED"))
        self.assertEqual(data["app_config"]["refs"], [
            {"file": SPI_START.as_posix(), "line": 19}, {"file": SPI_BUILD.as_posix(), "line": 8}])

    def test_launcher_and_neighbors_do_not_own_the_driver_option(self):
        for line, selector in [(18, "spi-bcm2711:-c"), (20, "spi-bcm2711:-c"), (19, "on:-c")]:
            with self.subTest(line=line, selector=selector):
                code, data = check(SPI_BUILD, SPI_START, line, selector=selector)
                self.assertEqual((code, data["app_config"]["code"]), (0, "APP_CONFIG_UNKNOWN"))
                self.assertEqual(data["app_config"]["refs"], [{"file": SPI_START.as_posix(), "line": line}])

    def test_unsupported_launcher_and_dynamic_values(self):
        driver = "spi-bcm2711 -c /system/etc/config/spi/spi.conf"
        with TemporaryDirectory() as tmp:
            script = Path(tmp) / "startup"
            for cmd in [f"on -d -u 0:524 {driver}", f"on -u $USER {driver}", f"env {driver}",
                        f"on -u 0:524 on -u 0:1 {driver}", "on -u 0:524 spi-bcm2711 -c \"$CONFIG\"",
                        "on -u 0:524 spi-bcm2711\n-c /system/etc/config/spi/spi.conf"]:
                with self.subTest(cmd=cmd):
                    script.write_text(cmd, encoding="utf-8")
                    code, data = check(SPI_BUILD, script, 1, selector="spi-bcm2711:-c")
                    self.assertEqual((code, data["app_config"]["code"]), (0, "APP_CONFIG_UNKNOWN"))

    def test_wrapped_driver_still_needs_a_declaration(self):
        with TemporaryDirectory() as tmp:
            build = Path(tmp) / "empty.build"
            build.write_text("# Local empty declaration control\n", encoding="utf-8")
            code, data = check(build, SPI_START, 19, ["--baseline", str(SPI_BUILD)], selector="spi-bcm2711:-c")
            self.assertEqual((code, data["app_config"]["code"]), (1, "APP_CONFIG_MISSING"))
            self.assertEqual([ref["line"] for ref in data["app_config"]["refs"]], [19, 8])

    def test_published_pairs(self):
        for build, script, line, packaging in [(OLD, OLD_START, 100, 5), (NEW, NEW_START, 29, 58)]:
            with self.subTest(build=build):
                code, data = check(build, script, line)
                self.assertEqual((code, data["findings"]), (0, []))
                self.assertEqual(data["app_config"]["code"], "APP_CONFIG_DECLARED")
                self.assertEqual(data["app_config"]["refs"], [
                    {"file": script.as_posix(), "line": line}, {"file": build.as_posix(), "line": packaging}])

    def test_cross_release_evidence(self):
        code, data = check(NEW, OLD_START, 100, ["--baseline", str(OLD)])
        self.assertEqual(code, 1)
        self.assertEqual([f["code"] for f in data["findings"]], ["APP_CONFIG_MISSING"])
        self.assertEqual([r["line"] for r in data["app_config"]["refs"]], [100, 5, 58])

    def test_unknown_operands_and_shell_constructs(self):
        with TemporaryDirectory() as tmp:
            script = Path(tmp)/"start.sh"
            for cmd in ['sensor -c "${CONFIG}"', 'sensor -c "$(getpath)"', 'sensor -c /system/*',
                        'sensor -c /system2/name', 'sensor -c /system/a/../b',
                        'sensor -c ./name', 'sensor -c /system/a && other', '# sensor -c /system/a',
                        'other -c /system/a', 'sensor -- -c /system/a', "sensor -c", "sensor -c /system/a -c /system/b",
                        'sensor -c /system/a | next', 'sensor -c /system/a; next']:
                with self.subTest(cmd=cmd):
                    script.write_text(cmd, encoding="utf-8")
                    code, data = check(NEW, script, 1)
                    self.assertEqual((code, data["app_config"]["code"]), (0, "APP_CONFIG_UNKNOWN"))

    def test_quoted_file_and_root_mount(self):
        with TemporaryDirectory() as tmp:
            script = Path(tmp)/"consumer"
            script.write_text('service --read "/config/a b" # config option', encoding="utf-8")
            model = parse_build('"/config/a b"=file\n', "files")
            result = inspect_config([str(script),"1","service:--read","/"], model, None)
            self.assertEqual(result.code, "APP_CONFIG_DECLARED")

    def test_link_is_unknown_and_directory_is_not_a_config_file(self):
        with TemporaryDirectory() as tmp:
            script = Path(tmp)/"consumer"
            script.write_text("sensor -c /system/cfg", encoding="utf-8")
            for declaration, expected in [("[type=link] /cfg=/elsewhere","APP_CONFIG_UNKNOWN"),
                                          ("[type=dir] /cfg","APP_CONFIG_MISSING")]:
                model = parse_build(declaration, "files")
                result = inspect_config([str(script),"1","sensor:-c","/system"],model,None)
                self.assertEqual(result.code, expected)
                self.assertEqual(result.refs[-1].file, "files")

    def test_invalid_location_and_read_only_source(self):
        self.assertEqual(check(NEW, NEW_START, 9999)[0], 2)
        with TemporaryDirectory() as tmp:
            script = Path(tmp)/"input"
            data = b"sensor -c /system/file"
            script.write_bytes(data)
            self.assertEqual(check(NEW, script, 1, ["--html", str(script)])[0], 2)
            self.assertEqual(script.read_bytes(), data)

    def test_manual_policy_composes(self):
        with TemporaryDirectory() as tmp:
            policy = Path(tmp)/"consumer.json"
            policy.write_text('{"required_paths":["/other"]}', encoding="utf-8")
            code, data = check(NEW, NEW_START, 29, ["--policy", str(policy)])
            self.assertEqual((code, [f["code"] for f in data["findings"]]), (1, ["REQUIRED_PATH"]))

    def test_require_app_evidence_matrix(self):
        dynamic = HERE / "evidence/app-config/dynamic.sh"
        for build, start, line, selector, expected, status in [
            (SPI_BUILD, SPI_START, 19, "spi-bcm2711:-c", 0, "passed"),
            (NEW, OLD_START, 100, "sensor:-c", 1, "blocked"),
            (NEW, dynamic, 2, "sensor:-c", 3, "inconclusive"),
        ]:
            with self.subTest(status=status):
                usual, default = check(build, start, line, selector=selector)
                code, strict = check(build, start, line, ["--require-app-config-evidence"], selector)
                self.assertEqual(usual, 0 if expected == 3 else expected)
                self.assertEqual(code, expected)
                self.assertEqual(strict.pop("ci_decision"), {
                    "status": status, "exit_code": code, "policy": "require-app-config-evidence"})
                self.assertEqual(default, strict)

    def test_unrelated_blocker_precedes_unknown(self):
        with TemporaryDirectory() as tmp:
            policy = Path(tmp) / "policy.json"
            policy.write_text('{"required_paths":["/missing"]}', encoding="utf-8")
            code, data = check(NEW, HERE/"evidence/app-config/dynamic.sh", 2,
                               ["--require-app-config-evidence", "--policy", str(policy)])
            self.assertEqual((code, data["ci_decision"]["status"], data["app_config"]["level"]),
                             (1, "blocked", "warning"))

    def test_evidence_policy_requires_its_input(self):
        with redirect_stderr(StringIO()):
            self.assertEqual(ifstrace.main(["check", str(NEW), "--require-app-config-evidence"]), 2)
        self.assertEqual(check(NEW, NEW_START, 9999, ["--require-app-config-evidence"])[0], 2)

    def test_independent_warning_does_not_invalidate_app_evidence(self):
        with TemporaryDirectory() as tmp:
            old, new, start = [Path(tmp)/name for name in ("old.build", "new.build", "start.sh")]
            old.write_text("[perms=0600] etc/foo=foo\n", encoding="utf-8")
            new.write_text("[perms=0644] etc/foo=foo\n", encoding="utf-8")
            start.write_text("sensor -c /system/etc/foo\n", encoding="utf-8")
            code, data = check(new, start, 1, ["--baseline", str(old), "--require-app-config-evidence"])
            self.assertEqual((code, data["ci_decision"]["status"]), (0, "passed"))
            self.assertEqual([(f["code"], f["level"]) for f in data["findings"]], [("MODE_CHANGED", "warning")])
