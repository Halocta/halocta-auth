"""Verify the source index, numbered archive files, and each indexed source input."""
import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("checksums", type=Path, help="path to the release's -sources.sha256 file")
args = parser.parse_args()
source_dir = args.checksums.parent
archives = {}
for line in args.checksums.read_text().splitlines():
    checksum, name = line.split("  ", 1)
    if not re.fullmatch(r"[0-9a-f]{64}", checksum) or not re.fullmatch(
        r"halocta-[\w.-]+-sources-(?:index\.tar\.gz|[0-9]+\.tar)", name
    ) or name in archives:
        raise SystemExit("Unexpected checksum entry")
    path = source_dir / name
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != checksum:
            raise SystemExit(f"Checksum mismatch for {name}")
    archives[name] = path

indexes = [path for name, path in archives.items() if name.endswith("-index.tar.gz")]
if len(indexes) != 1:
    raise SystemExit("Expected one source index")
with tarfile.open(indexes[0]) as index:
    records = json.load(index.extractfile("index.json"))
    coverage = json.load(index.extractfile("gaps.json"))
    for row in records:
        descriptor = row.get("descriptor")
        if descriptor and not index.getmember(descriptor).isfile():
            raise SystemExit(f"Missing package descriptor for {row['name']}")
expected = {}
for row in records:
    for item in row["inputs"]:
        if item["retrieval"] == "included":
            key = item["asset"], item["member"]
            if expected.setdefault(key, item["digest"]) != item["digest"]:
                raise SystemExit(f"Conflicting input hashes for {key}")
if len(expected) != coverage["verified_distinct_inputs"] or len(records) != coverage["package_revisions"]:
    raise SystemExit("Source coverage totals differ from index")

seen = set()
for name, path in archives.items():
    if path == indexes[0]:
        continue
    with tarfile.open(path, "r|") as tar:
        for entry in tar:
            key = name, entry.name
            if key not in expected or key in seen or not entry.isfile():
                raise SystemExit(f"Unexpected archive member in {name}")
            checksum = expected[key]
            algorithm = {64: "sha256", 128: "sha512"}[len(checksum)]
            with tar.extractfile(entry) as stream:
                if hashlib.file_digest(stream, algorithm).hexdigest() != checksum:
                    raise SystemExit(f"Source input checksum mismatch for {entry.name}")
            seen.add(key)
if seen != expected.keys():
    raise SystemExit("Missing source inputs")
print(f"Verified {len(records)} package records and {len(seen)} distinct source inputs.")
print(f"{len(coverage['open_items'])} records have outstanding source material.")
