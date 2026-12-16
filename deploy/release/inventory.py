"""Inventory the trusted, staged Linux/amd64 release, including compressed OCI layers."""
import argparse
import hashlib
import json
import re
import posixpath
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("bundle", type=Path)
parser.add_argument("node_programs", type=Path)
args = parser.parse_args()
bundle = args.bundle
dest = bundle / "third-party"
dest.mkdir(exist_ok=True)
records = []
issues = []
layers = []
LICENSE_FILE = re.compile(r"^(?:licen[cs]e|copying|notice|copyright|patents)(?:[.-].*)?$", re.I)

def record(artifact, name, version, origin, license, modification, materials):
    records.append(dict(artifact=artifact, name=name, version=version, source=origin,
                        license=license, modification=modification, materials=materials))

def go(*args):
    return subprocess.check_output(["go", *args], text=True).strip()

def terms(directory, prefix):
    copied = []
    if directory.is_dir():
        for src in sorted(directory.iterdir()):
            if not src.is_file() or not LICENSE_FILE.match(src.name):
                continue
            target = dest / prefix / src.name
            target.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(src, target)
            copied.append(str(target.relative_to(bundle)))
    return copied

def identify(files):
    body = "\n".join((bundle / path).read_text(errors="replace") for path in files)
    for marker, label in [("Apache License", "Apache-2.0"), ("Permission is hereby granted, free of charge", "MIT"),
                           ("Neither the name", "BSD-3-Clause"), ("Redistribution and use in source and binary forms", "BSD family")]:
        if marker.lower() in body.lower():
            return label
    return "see supplied text" if files else "REVIEW"

def binary(path, artifact):
    lines = go("version", "-m", str(path)).splitlines()
    version = lines[0].split()[-1]
    goroot = Path(go("env", "GOROOT"))
    if version == go("env", "GOVERSION"):
        files = terms(goroot, "go/" + version)
        for directory in sorted({src.parent for src in (goroot / "src/vendor").rglob("LICENSE*")}):
            files += terms(directory, "go/" + version + "/vendor/" + str(directory.relative_to(goroot / "src/vendor")))
    else:
        upstream = dest / "upstream" / ("Go-" + version.removeprefix("go") + "-LICENSE")
        files = [str(upstream.relative_to(bundle))] if upstream.is_file() else []
    record(artifact, "Go runtime and standard library", version, "https://go.dev/dl/", "BSD-3-Clause and included notices", "linked", files)
    for line in lines[1:]:
        fields = line.split()
        if fields and fields[0] == "mod" and fields[1] == "github.com/tianon/gosu":
            record(artifact, fields[1], fields[2], "https://github.com/tianon/gosu", "Apache-2.0",
                   "rebuilt from upstream 1.20 with the release Go toolchain", ["third-party/upstream/gosu-1.20-LICENSE","third-party/gosu-build.txt"])
        if not fields or fields[0] != "dep":
            continue
        name, ver = fields[1:3]
        info = json.loads(go("mod", "download", "-json", name + "@" + ver))
        if len(fields) > 3 and fields[3] != info.get("Sum"):
            raise ValueError("unexpected Go module hash: " + name)
        files = terms(Path(info["Dir"]), "go/" + name + "@" + ver)
        record(artifact, name, ver, "https://pkg.go.dev/" + name + "@" + ver,
               identify(files), "linked from Go module", files)

for program in [bundle / "packages" / n for n in ("admin-api", "employee-portal", "portal-ingress", "halocta-offline-ca.exe")]:
    binary(program, "packages/" + program.name)
for program in sorted(args.node_programs.iterdir()):
    binary(program, "native-runtime:halocta/" + program.name)

def paragraphs(data):
    return [dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(" "))
            for block in data.split("\n\n") if block.strip()]

runtime = next((bundle / "packages").glob("native-runtime-*.tar.gz"))
copyrights = set()
doc_links = {}
package_db = []
with tarfile.open(runtime, "r|gz") as src:
    for member in src:
        path = member.name.removeprefix("./")
        if member.issym() and path.startswith("usr/share/doc/"):
            doc_links[path] = posixpath.normpath(posixpath.join(posixpath.dirname(path), member.linkname))
        if path.startswith("usr/share/doc/") and path.endswith("/copyright"):
            copyrights.add(path)
        if member.isfile() and path == "var/lib/dpkg/status":
            package_db = paragraphs(src.extractfile(member).read().decode())
if not package_db:
    raise ValueError("site runtime lacks package inventory; rebuild from the matching site image")
for pkg in package_db:
    if pkg.get("Status") != "install ok installed":
        continue
    name = pkg["Package"]
    directory = "usr/share/doc/" + name
    visited = set()
    while directory in doc_links and directory not in visited:
        visited.add(directory)
        directory = doc_links[directory]
    path = directory + "/copyright"
    materials = ["native-runtime:" + path] if path in copyrights else []
    source = pkg.get("Source", name).split()
    if source[0] == "freeradius":
        if pkg["Version"] != "3.2.11+git":
            raise ValueError("Review FreeRADIUS sources for changed binary version")
        materials += ["third-party/source/freeradius-6f62142b.tar.gz"]
    if source[0] in ("isc-kea", "log4cplus"):
        pattern = "kea-*.tar.xz*" if source[0] == "isc-kea" else "log4cplus_*"
        materials += sorted(str(p.relative_to(bundle)) for p in (dest/"source").glob(pattern))
    if source[0] == "samba":
        source_version = source[1].strip("()") if len(source)>1 else pkg["Version"]
        if source_version != "2:4.15.13+dfsg-0ubuntu1.13":
            raise ValueError("Review Samba sources for changed binary version")
        materials += sorted(str(p.relative_to(bundle)) for p in (dest/"source").glob("samba_*"))
    record("native-runtime", name, pkg["Version"], pkg.get("Homepage") or ("Ubuntu source package: " + pkg.get("Source", name)),
           "see Debian copyright" if materials else "REVIEW",
           "upstream distribution binary in filtered filesystem", materials)

    records[-1]["source_package"] = source[0]
    records[-1]["source_version"] = source[1].strip("()") if len(source)>1 else pkg["Version"]

# OCI blobs are content addressed. Examine each layer, including files hidden
# by later layers. Only regular blob files are materialized into a temporary dir.
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    with tarfile.open(bundle / "images.tar.gz", "r|gz") as src:
        for member in src:
            if not member.isfile():
                continue
            if member.name == "manifest.json" or re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", member.name):
                path = root / member.name
                path.parent.mkdir(exist_ok=True, parents=True)
                with path.open("xb") as out:
                    shutil.copyfileobj(src.extractfile(member), out)
                if member.name.startswith("blobs/"):
                    with path.open("rb") as blob:
                        assert hashlib.file_digest(blob, "sha256").hexdigest() == path.name
    for img in json.loads((root / "manifest.json").read_text()):
        name = img["RepoTags"][0]
        cfg = json.loads((root / img["Config"]).read_text())
        db = ""
        for layer in img["Layers"]:
            paths = []
            with tarfile.open(root / layer, "r|*") as src:
                for member in src:
                    path = member.name.removeprefix("./")
                    if not member.isfile():
                        continue
                    paths.append(path)
                    if member.mode & 0o111 and member.size > 64:
                        file = src.extractfile(member)
                        if file.read(4) == b"\x7fELF":
                            probe = root / "executable"
                            with probe.open("wb") as target:
                                target.write(b"\x7fELF")
                                shutil.copyfileobj(file, target)
                            if b"\xff Go buildinf:" in probe.read_bytes():
                                binary(probe, name + ":" + path)
                    if path.endswith((".map", ".tsx", ".go", ".key")) or path.split("/")[-1] in (".env", "id_rsa"):
                        issues.append({"image": name, "layer": Path(layer).name, "path": path})
                    if path in ("lib/apk/db/installed", "usr/lib/apk/db/installed"):
                        db = src.extractfile(member).read().decode()
                    if path in ("lib/apk/db/.wh.installed", "usr/lib/apk/db/.wh.installed"):
                        db = ""
            layers.append(dict(image=name, digest=Path(layer).name, files=len(paths)))
        for block in db.strip().split("\n\n"):
            f = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
            if "P" in f:
                record(name, f["P"], f["V"], f.get("U", "") or ("Alpine aport " + f.get("o", f["P"])),
                       f.get("L", "REVIEW"), "upstream APK", ["APK metadata inside image"])
                records[-1]["source_package"] = f.get("o",f["P"])
                if f.get("c"):
                    records[-1]["aports_commit"] = f["c"]
                if f.get("o") == "busybox":
                    materials = ["third-party/source/busybox-" + f["V"].split("-r")[0] + ".tar.bz2",
                                 "third-party/source/busybox-aports-" + f["c"] + ".tar.gz"]
                    if not all((bundle / path).is_file() for path in materials):
                        raise ValueError("Review BusyBox sources for changed package version")
                    records[-1]["materials"] += materials
        for var, product, url, lic in [("REDIS_VERSION", "Redis", "https://github.com/redis/redis", "RSALv2 OR SSPLv1"),
                                       ("PG_VERSION", "PostgreSQL", "https://www.postgresql.org/ftp/source/", "PostgreSQL"),
                                       ("NGINX_VERSION", "NGINX", "https://nginx.org/en/download.html", "BSD-2-Clause")]:
            for env in cfg["config"].get("Env", []):
                if env.startswith(var + "="):
                    record(name, product, env.split("=", 1)[1], url, lic, "upstream image", ["see third-party/upstream"])
        layers.append(dict(image=name, config=Path(img["Config"]).name, user=cfg["config"].get("User", ""),
                           env_names=[x.split("=", 1)[0] for x in cfg["config"].get("Env", [])],
                           history_entries=len(cfg.get("history", []))))

for pkg in json.loads((bundle / "packages/ui/third-party/index.json").read_text()):
    texts = ["packages/ui/third-party/" + pkg["name"] + "@" + pkg["version"] + "/" + f for f in pkg["texts"]]
    if pkg["name"] == "@ant-design/icons-svg" and pkg["version"] == "4.6.0" and not texts:
        texts = ["third-party/upstream/Ant-Design-icons-svg-4.6.0-LICENSE"]
    record("packages/ui", pkg["name"], pkg["version"], pkg["source"], pkg["license"], pkg["modification"],
           texts)
for file, data in [("inventory.json", records), ("layers.json", layers), ("layer-review.json", issues)]:
    (dest / file).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")

