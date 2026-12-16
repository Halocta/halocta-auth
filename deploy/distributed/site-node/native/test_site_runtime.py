"""Exercise the site image and cache pipeline with synthetic application files."""
import gzip
import io
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
runtime = runpy.run_path(str(HERE / "refresh-runtime.py"))
refresh = runtime["refresh"]
PROGRAMS = runtime["PROGRAMS"]
THIRD_PARTY = b"\x00\xffoldapp: opaque package content\n"


class SiteRuntimeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.programs = [self.dir / name for name in sorted(PROGRAMS)]
        for path in self.programs:
            path.write_bytes(b"current " + path.name.encode())
        self.source = self.dir / "input.tar.gz"
        self.output = self.dir / "site.tar.gz"

    def fixture(self, app="oldapp", image=False, bad_link=False):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            def add(name, data=b"", target=None):
                entry = tarfile.TarInfo("./" + name)
                entry.mode = 0o755
                if target:
                    entry.type, entry.linkname = tarfile.SYMTYPE, target
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))

            add("usr/lib/test.so", THIRD_PARTY)
            add("var/lib/dpkg/status", b"package manifest")
            add(f"var/lib/{app}/node/node.json", b"must not ship")
            add(f"opt/{app}/winbind-member.sh", b"obsolete script")
            add(f"opt/{app}/build/kea-packages.py", b"build tool")
            add("etc/freeradius/dictionary", b"# keep vendor header\n" +
                f"$INCLUDE /var/lib/{app}/radius/dictionary.{app}\n".encode())
            for name, target in runtime["radius_links"](app).items():
                if image and name.endswith("/eap"):
                    target = "../mods-available/eap"
                if bad_link and name.endswith("/clients.conf"):
                    target = "/unexpected"
                add(name, target=target)
            if image:
                add("etc/freeradius/sites-enabled/default", target="../sites-available/default")
                add("etc/freeradius/sites-enabled/inner-tunnel", target="../sites-available/inner-tunnel")
                add("etc/shadow", b"must not ship")
            for name in sorted(PROGRAMS):
                if not image and name == "dhcp-sensor":
                    continue
                add(f"{app}/{name}", b"old program")
        data = buf.getvalue()
        if image:
            data = subprocess.check_output([sys.executable, str(HERE / "runtime-files.py")], input=data)
        self.source.write_bytes(gzip.compress(data))

    def check_runtime(self):
        refresh(self.source, self.output, self.programs)
        with tarfile.open(self.output) as tar:
            names = [name.removeprefix("./") for name in tar.getnames()]
            self.assertEqual(len(names), len(set(names)))
            self.assertFalse(any("oldapp" in name or "sites-enabled/default" in name or
                                 "sites-enabled/inner-tunnel" in name or "/build/" in name or
                                 name.endswith(("node.json", "shadow")) for name in names))
            self.assertTrue(tar.getmember("var/lib/halocta").isdir())
            for path in self.programs:
                entry = tar.getmember("halocta/" + path.name)
                self.assertEqual(tar.extractfile(entry).read(), path.read_bytes())
                self.assertEqual(entry.mode, 0o755)
            self.assertEqual(tar.extractfile("opt/halocta/winbind-member.sh").read(), runtime["MEMBER"].read_bytes())
            self.assertEqual(tar.extractfile("./usr/lib/test.so").read(), THIRD_PARTY)
            self.assertEqual(tar.extractfile("./var/lib/dpkg/status").read(), b"package manifest")
            self.assertEqual(tar.extractfile("./etc/freeradius/dictionary").read(),
                             b"# keep vendor header\n$INCLUDE /var/lib/halocta/radius/dictionary.halocta\n")
            for name, target in runtime["radius_links"]("halocta").items():
                self.assertTrue(tar.getmember(name).issym())
                self.assertEqual(tar.getmember(name).linkname, target)

    def test_cache_and_repeated_refresh(self):
        self.fixture()
        self.check_runtime()
        again = self.dir / "repeat.tar.gz"
        refresh(self.output, again, self.programs)
        self.assertEqual(again.read_bytes(), self.output.read_bytes())

    def test_image_before_and_after_directory_change(self):
        for app in ("oldapp", "halocta"):
            with self.subTest(app=app):
                self.fixture(app, image=True)
                self.check_runtime()
                self.output.unlink()

    def test_invalid_link_or_missing_replacement_stops_build(self):
        self.fixture(bad_link=True)
        with self.assertRaisesRegex(ValueError, "RADIUS link"):
            refresh(self.source, self.output, self.programs)
        self.assertFalse(self.output.exists())
        with self.assertRaisesRegex(ValueError, "complete set"):
            refresh(self.source, self.output, self.programs[:-1])
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
