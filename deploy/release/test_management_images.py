"""Exercise the management image filter using synthetic Docker/OCI archives only."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
select_images = runpy.run_path(str(HERE / "management-images.py"))["select_images"]
TAGS = {
    "alpine": "halocta-preview/alpine:" + "a" * 64,
    "nginx": "halocta-preview/nginx:patched-" + "b" * 24,
    "postgres": "halocta-preview/postgres:gosu-" + "c" * 24 + "-" + "d" * 64,
}
REDIS = "halocta-preview/redis:patched-" + "e" * 24


def add_file(archive, name, data):
    header = tarfile.TarInfo(name)
    header.size = len(data)
    archive.addfile(header, io.BytesIO(data))


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def path(desc):
    return "blobs/sha256/" + desc["digest"].split(":")[1]


class ManagementImageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "input.tar.gz"
        self.output = Path(tmp.name) / "output.tar.gz"
        self.blobs = {}
        self.index = []
        self.legacy = []

    def blob(self, media, data):
        desc = {"mediaType": "application/vnd.oci.image." + media,
                "digest": digest(data), "size": len(data)}
        self.blobs[path(desc)] = data
        return desc

    def layer(self, name):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as layer:
            add_file(layer, "usr/share/" + name, name.encode())
            if name == "postgres":
                add_file(layer, "usr/local/bin/gosu", b"upstream helper")
        raw = buf.getvalue()
        return self.blob("layer.v1.tar+gzip", gzip.compress(raw, mtime=0)), digest(raw)

    def fixture(self, old_cache=False, arch="amd64", extra_env=()):
        base = self.layer("shared-base")
        tags = dict(TAGS)
        if old_cache:
            tags["redis"] = REDIS
            self.layer("orphan")
        for name, tag in tags.items():
            layers, ids = zip(base, self.layer(name))
            env = ["REDIS_VERSION=7.4.12"] if name == "redis" else []
            if name == "nginx":
                env.extend(extra_env)
            config = self.blob("config.v1+json", json.dumps({
                "os": "linux", "architecture": arch, "config": {"Env": env},
                "rootfs": {"type": "layers", "diff_ids": ids},
                "history": [{}, {"created_by": "fetch gosu.asc" if name == "postgres" else name}],
            }).encode())
            desc = self.blob("manifest.v1+json", json.dumps({
                "schemaVersion": 2, "config": config, "layers": layers,
            }).encode())
            self.index.append(desc)
            self.legacy.append({"Config": path(config), "Layers": [path(layer) for layer in layers]})
            self.set_tag(-1, tag)

    def set_tag(self, i, tag):
        self.legacy[i]["RepoTags"] = [tag]
        self.index[i]["annotations"] = {
            "io.containerd.image.name": "docker.io/" + tag,
            "org.opencontainers.image.ref.name": tag.split(":")[1],
        }

    def write_archive(self, duplicate=False, mode="w:gz"):
        with tarfile.open(self.source, mode) as archive:
            add_file(archive, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
            add_file(archive, "index.json", json.dumps({"schemaVersion": 2, "manifests": self.index}).encode())
            # Docker and OCI entries may be in different orders.
            add_file(archive, "manifest.json", json.dumps(self.legacy[::-1]).encode())
            for name, data in self.blobs.items():
                add_file(archive, name, data)
            if duplicate:
                add_file(archive, "index.json", b"{}")

    def check_selection(self):
        self.write_archive()
        tags = dict(TAGS, nginx="docker.io/" + TAGS["nginx"])
        select_images(self.source, self.output, tags)
        with tarfile.open(self.output, "r:gz") as archive:
            self.assertEqual(len(archive.getnames()), len(set(archive.getnames())))
            files = {m.name: archive.extractfile(m).read() for m in archive if m.isfile()}
        selected = json.loads(files["index.json"])["manifests"]
        entries = json.loads(files["manifest.json"])
        self.assertCountEqual(selected, self.index[:3])
        self.assertCountEqual(entries, self.legacy[:3])
        self.assertCountEqual([e["RepoTags"][0] for e in entries], TAGS.values())
        # Compare the complete blob set, including the shared layer exactly once.
        expected = {path(desc) for desc in self.index[:3]}
        for entry in self.legacy[:3]:
            expected.update([entry["Config"], *entry["Layers"]])
        self.assertEqual(set(files), expected | {"index.json", "manifest.json", "oci-layout"})
        for name in expected:
            self.assertEqual(files[name], self.blobs[name])

    def test_fresh_three_image_build(self):
        self.fixture()
        self.index[0]["platform"] = {"os": "linux", "architecture": "amd64"}
        self.check_selection()

    def test_fresh_postgres_from_replace_gosu(self):
        self.fixture()
        base = self.index[2]["digest"]
        self.set_tag(2, "halocta-preview/postgres:" + base[7:])
        self.write_archive(mode="w")
        helper = self.source.parent / "gosu"
        helper.write_bytes(b"rebuilt helper")
        tag = f"halocta-preview/postgres:gosu-{digest(helper.read_bytes())[7:31]}-{base[7:]}"
        patched = self.source.parent / "patched.tar.gz"
        subprocess.run([sys.executable, "-B", HERE / "replace-gosu.py", self.source,
                        helper, base, tag, patched], check=True)
        select_images(patched, self.output, dict(TAGS, postgres=tag))
        with tarfile.open(self.output, "r:gz") as archive:
            index = json.load(archive.extractfile("index.json"))
            pg = index["manifests"][2]
            self.assertEqual(pg["annotations"]["org.opencontainers.image.ref.name"], tag.split(":")[1])
            manifest = json.load(archive.extractfile(path(pg)))
            self.assertEqual(manifest["annotations"]["org.opencontainers.image.base.digest"], base)
            self.assertNotIn(path(self.index[2]), archive.getnames())

    def test_old_cache_drops_redis_and_all_unreferenced_blobs(self):
        self.fixture(old_cache=True)
        self.check_selection()

    def reject(self, tags=None, duplicate=False):
        self.write_archive(duplicate)
        with self.assertRaises((ValueError, KeyError)):
            select_images(self.source, self.output, TAGS if tags is None else tags)
        self.assertFalse(self.output.exists())

    def test_allowlist_requires_the_three_expected_tags(self):
        self.fixture(old_cache=True)
        for tags in (dict(TAGS, redis=REDIS), dict(TAGS, nginx=REDIS),
                     {"alpine": TAGS["alpine"], "nginx": TAGS["nginx"]},
                     dict(TAGS, alpine="halocta-preview/alpine:" + "f" * 64)):
            with self.subTest(tags=tags):
                self.reject(tags)

    def test_cache_and_requested_tags_cannot_agree_on_unpinned_versions(self):
        self.fixture()
        for i, (name, tag) in enumerate(TAGS.items()):
            for invalid in ("halocta-preview/" + name + ":latest", tag[:-1], tag[:-1] + "z"):
                with self.subTest(tag=invalid):
                    self.set_tag(i, invalid)
                    self.reject({**TAGS, name: invalid})
            self.set_tag(i, tag)

    def test_missing_selected_image(self):
        self.fixture(old_cache=True)
        self.index.pop(1)
        self.reject()

    def test_missing_or_corrupted_selected_blobs(self):
        self.fixture()
        for name in (path(self.index[0]), self.legacy[0]["Config"], self.legacy[0]["Layers"][1]):
            original = self.blobs.pop(name)
            with self.subTest(missing=name):
                self.reject()
            # Preserve valid JSON and the original descriptor size. Only the hash changes.
            if original.startswith(b"{"):
                changed = original.replace(b": ", b":\t", 1)
            else:
                changed = original[:4] + b"\x01" + original[5:]  # gzip timestamp
            self.assertNotEqual(changed, original)
            self.blobs[name] = changed
            with self.subTest(corrupt=name):
                self.reject()
            self.blobs[name] = original

    def test_wrong_descriptor_size(self):
        self.fixture()
        self.index[0]["size"] += 1
        self.reject()

    def test_docker_and_oci_layer_disagreement(self):
        self.fixture(old_cache=True)
        self.legacy[0]["Layers"][1] = self.legacy[-1]["Layers"][1]
        self.reject()

    def test_wrong_oci_image_name(self):
        self.fixture()
        self.index[1]["annotations"]["io.containerd.image.name"] = REDIS
        self.reject()

    def test_wrong_oci_ref_name(self):
        self.fixture()
        self.index[1]["annotations"]["org.opencontainers.image.ref.name"] = REDIS.split(":")[1]
        self.reject()

    def test_oci_platform_disagrees_with_config(self):
        self.fixture()
        for platform in ({"os": "linux", "architecture": "arm64"},
                         {"os": "windows", "architecture": "amd64"}, {}):
            with self.subTest(platform=platform):
                self.index[0]["platform"] = platform
                self.reject()

    def test_redis_environment_in_selected_image(self):
        self.fixture(extra_env=["REDIS_VERSION=7.4.12"])
        self.reject()

    def test_unsupported_architecture(self):
        self.fixture(arch="arm64")
        self.reject()

    def test_duplicate_archive_entry(self):
        self.fixture()
        self.reject(duplicate=True)

    def test_duplicate_docker_config(self):
        self.fixture()
        self.legacy.append(self.legacy[0])
        self.reject()


if __name__ == "__main__":
    unittest.main()
