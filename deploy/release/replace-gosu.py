"""Replace gosu in its original OCI layer, keeping PostgreSQL's entrypoint and configuration.

Inputs are docker save's single-platform OCI layout, a digest-pinned upstream image
and a locally rebuilt executable. The output contains only reachable layer blobs.
"""
import copy
import gzip
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

archive, program, upstream, new_tag, output = sys.argv[1:]
def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()

def blob(digest):
    algo, hexdigest = digest.split(":")
    if algo != "sha256" or len(hexdigest) != 64:
        raise ValueError("Expected sha256 OCI digest")
    return "blobs/sha256/" + hexdigest

def json_bytes(data):
    return json.dumps(data, separators=(",", ":")).encode()

def put(tar, name, data):
    entry = tarfile.TarInfo(name)
    entry.size = len(data)
    tar.addfile(entry, io.BytesIO(data))

def image_layer(src, executable):
    out = io.BytesIO()
    found = 0
    with tarfile.open(fileobj=io.BytesIO(src), mode="r:*") as old, tarfile.open(fileobj=out,mode="w") as new:
        for entry in old:
            if entry.name.removeprefix("./") == "usr/local/bin/gosu":
                if not entry.isfile() or entry.mode & 0o6000:
                    raise ValueError("Unexpected gosu file type or permissions")
                updated = copy.copy(entry)
                updated.size = len(executable)
                new.addfile(updated,io.BytesIO(executable))
                found += 1
            else:
                new.addfile(entry, old.extractfile(entry) if entry.isfile() else None)
    if found != 1:
        raise ValueError("Expected exactly one gosu in its original layer")
    return out.getvalue()

with tarfile.open(archive, "r:") as src:
    def read(name):
        return src.extractfile(name).read()

    def read_blob(desc):
        data = read(blob(desc["digest"]))
        if sha(data) != desc["digest"] or desc["size"] != len(data):
            raise ValueError("OCI blob checksum mismatch")
        return data

    changes = {}
    def replace(desc, data):
        digest = sha(data)
        changes[blob(digest)] = data
        desc.update(size=len(data),digest=digest)

    index = json.loads(read("index.json"))
    legacy = json.loads(read("manifest.json"))
    target, = (d for d in index["manifests"] if d["digest"] == upstream)
    manifest = json.loads(read_blob(target))
    config = json.loads(read_blob(manifest["config"]))
    old, = (x for x in legacy if x["Config"] == blob(manifest["config"]["digest"]))
    layers = [x for x in config["history"] if not x.get("empty_layer")]
    layer_index, = (i for i,x in enumerate(layers) if "gosu.asc" in x.get("created_by",""))
    layer = manifest["layers"][layer_index]
    if not layer["mediaType"].endswith("+gzip"):
        raise ValueError("Expected a gzip-compressed upstream layer")
    raw = image_layer(read_blob(layer), Path(program).read_bytes())
    config["rootfs"]["diff_ids"][layer_index] = sha(raw)
    layers[layer_index]["created_by"] += " ; Halocta rebuilt gosu from the recorded upstream source"
    replace(layer,gzip.compress(raw,compresslevel=5,mtime=0))
    replace(manifest["config"],json_bytes(config))
    old["Config"] = blob(manifest["config"]["digest"])
    old["Layers"][layer_index] = blob(layer["digest"])
    old["RepoTags"] = [new_tag]
    manifest.setdefault("annotations",{})["org.opencontainers.image.base.digest"] = upstream
    replace(target,json_bytes(manifest))
    target["annotations"] = {"io.containerd.image.name":"docker.io/"+new_tag,
                             "org.opencontainers.image.ref.name":new_tag.split(":")[-1]}
    keep = set()
    for desc in index["manifests"]:
        name = blob(desc["digest"])
        keep.add(name)
        obj = json.loads(changes[name] if name in changes else read_blob(desc))
        keep.update(blob(d["digest"]) for d in [obj["config"],*obj["layers"]])
    with tarfile.open(output,"w:gz",compresslevel=1) as dest:
        put(dest,"index.json",json_bytes(index))
        put(dest,"manifest.json",json_bytes(legacy))
        put(dest,"oci-layout",read("oci-layout"))
        for name in sorted(keep):
            if name in changes:
                put(dest,name,changes[name])
            else:
                dest.addfile(src.getmember(name),src.extractfile(name))
