"""Test update rollback guards and archive publication boundaries offline."""

import io
import json
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest

import ci


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.config = {"repository": "dolonet/mtg-multi", "minimum_tag": "v1.15.0", "minimum_commit": "a" * 40}
        self.release = {"tag_name": "v1.15.0", "draft": False, "prerelease": False}

    def test_reviewed_baseline_accepted(self):
        source = ci.select_source(self.config, self.release, "a" * 40, None)
        self.assertEqual(source["commit"], "a" * 40)

    def test_retagged_baseline_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "tag moved"):
            ci.select_source(self.config, self.release, "b" * 40, None)

    def test_previously_published_tag_is_pinned(self):
        self.release["tag_name"] = "v1.16.0"
        previous = {"source": {"tag": "v1.16.0", "commit": "b" * 40}}
        with self.assertRaisesRegex(RuntimeError, "tag moved"):
            ci.select_source(self.config, self.release, "c" * 40, previous)

    def test_latest_release_cannot_roll_back(self):
        previous = {"source": {"tag": "v1.16.0", "commit": "b" * 40}}
        with self.assertRaisesRegex(RuntimeError, "downgrade"):
            ci.select_source(self.config, self.release, "a" * 40, previous)

    def test_preview_draft_and_shell_metacharacters_rejected(self):
        for release in (dict(self.release, prerelease=True), dict(self.release, draft=True),
                        dict(self.release, tag_name="v1.16.0-rc1"), dict(self.release, tag_name="v1.16.0;echo injected")):
            with self.subTest(release=release), self.assertRaises(RuntimeError):
                ci.select_source(self.config, release, "a" * 40, None)

    def test_missing_or_changed_assets_are_not_accepted(self):
        expected = {name: {"git_blob_sha": "a" * 40, "size": 10} for name in ci.ASSETS}
        tree = {"tree": [{"path": name, "size": 10, "sha": "a" * 40, "type": "blob", "mode": "100644"} for name in ci.ASSETS]}
        ci.verify_tree(tree, expected)
        tree["tree"][0]["sha"] = "b" * 40
        with self.assertRaises(RuntimeError):
            ci.verify_tree(tree, expected)
        tree["tree"] = []
        with self.assertRaises(RuntimeError):
            ci.verify_tree(tree, expected)


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name)
        self.selected = {"source": {"repository": "dolonet/mtg-multi", "tag": "v1.15.0", "commit": "a" * 40},
                         "recipe_sha256": "b" * 64, "recipe_commit": "c" * 40,
                         "build_key": "fixture", "goos": "freebsd", "goarch": "amd64", "freebsd_test_release": "14.3"}
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[7] = 9
        struct.pack_into("<H", header, 18, 62)
        self.binary = bytes(header)
        self.info = dict(self.selected, tests={"upstream_go_tests": "passed", "freebsd": {
            "passed": True, "system": "FreeBSD", "release": "14.3-RELEASE", "binary_sha256": ci.sha256(self.binary)}})

    def create(self, extra=False, binary=None):
        ci.write_json(self.output / "info.json", self.info)
        metadata = (self.output / "info.json").read_bytes()
        files = {"unbound_m": binary or self.binary, "info.json": metadata, "LICENSE": b"license", "LICENSE.telemt": b"license"}
        if extra:
            files["../../unexpected"] = b"unsafe"
        with tarfile.open(self.output / ci.ARCHIVE, "w:gz") as archive:
            for name, data in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        sums = "".join(f"{ci.sha256((self.output / name).read_bytes())}  {name}\n" for name in (ci.ARCHIVE, "info.json"))
        (self.output / "SHA256SUMS").write_text(sums, encoding="ascii", newline="\n")

    def test_verified_archive_accepted(self):
        self.create()
        ci.inspect_package(self.output, self.selected)

    def test_archive_path_injection_rejected_without_extracting(self):
        self.create(extra=True)
        with self.assertRaisesRegex(RuntimeError, "members"):
            ci.inspect_package(self.output, self.selected)

    def test_different_binary_rejected_even_with_new_checksums(self):
        self.create(binary=self.binary + b"changed")
        with self.assertRaisesRegex(RuntimeError, "tested binary"):
            ci.inspect_package(self.output, self.selected)

    def test_wrong_os_rejected(self):
        header = bytearray(self.binary)
        header[7] = 0
        self.create(binary=bytes(header))
        with self.assertRaisesRegex(RuntimeError, "FreeBSD"):
            ci.inspect_package(self.output, self.selected)

    def test_checksum_tampering_rejected(self):
        self.create()
        (self.output / ci.ARCHIVE).write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "Checksum"):
            ci.inspect_package(self.output, self.selected)

    def test_test_failure_is_not_publishable(self):
        self.info["tests"]["freebsd"]["passed"] = False
        self.create()
        with self.assertRaisesRegex(RuntimeError, "test result"):
            ci.inspect_package(self.output, self.selected)


if __name__ == "__main__":
    unittest.main()
