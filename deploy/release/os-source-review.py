"""Build a source review ledger for Ubuntu packages and every shipped Alpine layer.

Reads an unpacked offline kit. Fetching source archives is a separate step so the
ledger can also be recreated by a reviewer without network access.
"""
import argparse
import json
import re
import shutil
import tarfile
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("bundle", type=Path)
parser.add_argument("output", type=Path)
args = parser.parse_args()
records = {}
def add(family, package, version, ref, license, artifact):
    key = family, package, version, ref
    row = records.setdefault(key, dict(family=family, name=package, version=version, revision=ref,
                                       licenses=set(), artifacts=set()))
    row["licenses"].add(license)
    row["artifacts"].add(artifact)

for item in json.loads((args.bundle/"third-party/inventory.json").read_text()):
    if item["artifact"] == "native-runtime":
        add("Ubuntu", item["source_package"], item["source_version"], "", item["license"], "site runtime")
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    with tarfile.open(args.bundle/"images.tar.gz","r|gz") as src:
        for member in src:
            if member.isfile() and (member.name == "manifest.json" or re.fullmatch(r"blobs/sha256/[0-9a-f]{64}",member.name)):
                path = work / member.name
                path.parent.mkdir(parents=True,exist_ok=True)
                with path.open("xb") as dest:
                    shutil.copyfileobj(src.extractfile(member),dest)
    for image in json.loads((work/"manifest.json").read_text()):
        repository = image["RepoTags"][0].rsplit("/",1)[-1].split(":")[0]
        for n, layer in enumerate(image["Layers"]):
            with tarfile.open(work/layer,"r|*") as src:
                for member in src:
                    if not member.isfile() or member.name.removeprefix("./") not in ("lib/apk/db/installed","usr/lib/apk/db/installed"):
                        continue
                    for block in src.extractfile(member).read().decode().strip().split("\n\n"):
                        f=dict(line.split(":",1) for line in block.splitlines() if ":" in line)
                        if "P" in f:
                            add("Alpine",f.get("o",f["P"]),f["V"],f.get("c",""),f.get("L","unclassified"),
                                f"{repository} layer {n+1} ({Path(layer).name})")
for row in records.values():
    row["artifacts"] = sorted(row["artifacts"])
    row["licenses"] = sorted(row["licenses"])
args.output.write_text(json.dumps([records[key] for key in sorted(records)],indent=2)+"\n")
