"""Counterexamples for QNX inventory-only symlink regression checking."""
import unittest

from ifs_links import ImagePaths, link_regressions
from ifs_model import Entry, Ref, parse_build


def namespace(rows):
    entries = {}
    for line, (path, target) in enumerate(rows, 1):
        entries[path] = Entry(Ref("input", line), link=target, kind="link" if target else "file")
    return ImagePaths(entries)


class LinkChecks(unittest.TestCase):
    def test_relative_target_under_nonroot_mount(self):
        space = namespace([("/ifs/lib/libc", "libc.6"), ("/ifs/lib/libc.6", None)])
        self.assertEqual(space.resolve("/ifs/lib/libc").path, "/ifs/lib/libc.6")

    def test_parent_link_is_expanded_before_dotdot(self):
        rows = [("/app/bin", "/version/a/bin"), ("/run", "app/bin/../data"),
                ("/version/a/bin/tool", None), ("/version/a/data", None)]
        result = namespace(rows).resolve("/run")
        self.assertEqual((result.status, result.path), ("resolved", "/version/a/data"))
        self.assertEqual([r.line for r in result.refs], [2, 1, 4])

    def test_regular_file_cannot_be_a_parent(self):
        space = namespace([("/tool", None), ("/run", "/tool/../peer"), ("/peer", None)])
        self.assertEqual(space.resolve("/run").status, "non-directory component")

    def test_new_cycle_reports_both_edges(self):
        good = namespace([("/a", "/b"), ("/b", None)])
        bad = namespace([("/a", "/b"), ("/b", "/a")])
        findings = link_regressions(good, bad, {"/a"})
        self.assertEqual([(f.code, f.level) for f in findings],
                         [("LINK_TARGET_LOST", "error"), ("LINK_TARGET_LOST", "warning")])
        self.assertIn("link cycle", findings[0].message)

    def test_runtime_links_do_not_generate_loss_findings(self):
        space = namespace([("/tmp", "/dev/shmem"), ("/var/log", "/tmp")])
        self.assertEqual(link_regressions(space, space, {"/var/log"}), [])

    def test_valid_retarget_and_repeated_link(self):
        good = namespace([("/alias", "/base"), ("/base/x", None), ("/start", "/base/x")])
        new = namespace([("/alias", "/base"), ("/base/x", None), ("/start", "/alias/../alias/x")])
        self.assertEqual(link_regressions(good, new, {"/start"}), [])

    def test_preserve_buildfile_link_target(self):
        build = parse_build("[type=link] /bin/start=../sbin/launch\n/sbin/launch=payload", "x")
        result = ImagePaths(build.entries).resolve("/bin/start")
        self.assertEqual((result.status, result.path), ("resolved", "/sbin/launch"))

    def test_relative_link_to_implicit_directory(self):
        space = namespace([("/tree/bin/prog", None), ("/boot/bin", "../tree/bin")])
        self.assertEqual(space.resolve("/boot/bin").status, "resolved")
        self.assertEqual(space.resolve("/boot/bin/prog").path, "/tree/bin/prog")
