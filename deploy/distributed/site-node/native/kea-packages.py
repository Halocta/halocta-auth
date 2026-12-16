"""Pinned DHCP runtime packages for the Ubuntu 22.04 site image and its offline updates."""
import argparse
import gzip
import hashlib
import io
import os
import shutil
from pathlib import Path
import subprocess
import tarfile
import tempfile
import urllib.request

LOCK = Path(__file__).with_name("kea-debs.lock")


def packages(directory, fetch):
    result = []
    for line in LOCK.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        digest, url = line.split()
        path = directory / url.rsplit("/", 1)[1]
        if fetch and not path.exists():
            with urllib.request.urlopen(url, timeout=90) as src, path.open("xb") as dest:
                shutil.copyfileobj(src, dest)
        with path.open("rb") as src:
            checksum = hashlib.sha256()
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                checksum.update(chunk)
            if checksum.hexdigest() != digest:
                raise ValueError("package digest mismatch: " + path.name)
        result.append(path)
    return result


def overlay(base, output, debs, agent, sensor):
    # Only add the binaries, shared libraries and original license files needed
    # by this portable root. Systemd belongs to the host outside the root.
    files = {}
    records = []
    for deb in debs:
        control = subprocess.check_output(["dpkg-deb", "-f", deb], text=True).strip()
        records.append(control.replace("\nVersion:", "\nStatus: install ok installed\nVersion:", 1))
        archive = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", deb])
        with tarfile.open(fileobj=io.BytesIO(archive)) as src:
            for m in src:
                name = m.name.removeprefix("./")
                if not name.startswith(("usr/lib/x86_64-linux-gnu/", "usr/sbin/", "usr/share/doc/")):
                    continue
                if m.isdir():
                    continue
                if not (m.isfile() or m.issym()) or m.mode & 0o6000:
                    raise ValueError("unexpected package member: " + name)
                if name in files:
                    raise ValueError("overlapping packages: " + name)
                m.name = name
                files[name] = (m, src.extractfile(m).read() if m.isfile() else None)
    required = ("usr/sbin/kea-dhcp4", "usr/sbin/kea-lfc",
                "usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_ha.so",
                "usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so")
    if any(name not in files for name in required):
        raise ValueError("missing required Kea component")
    seen = set()
    with tarfile.open(base, "r|gz") as src, output.open("xb") as out:
        with gzip.GzipFile(filename="", fileobj=out, mode="wb", compresslevel=1, mtime=0) as comp:
            with tarfile.open(fileobj=comp, mode="w|") as dest:
                for m in src:
                    name = m.name.removeprefix("./").rstrip("/")
                    if name in seen or name in files:
                        raise ValueError("unexpected existing path " + name)
                    seen.add(name)
                    if name == "var/lib/dpkg/status":
                        data = src.extractfile(m).read().rstrip()+b"\n\n"
                        for para in records:
                            pkg = para.splitlines()[0]
                            if pkg.encode()+b"\n" in data:
                                raise ValueError("package already installed: "+pkg)
                            data += para.encode()+b"\n\n"
                        m.size = len(data)
                        dest.addfile(m, io.BytesIO(data))
                    elif name == "halocta/node-agent":
                        with agent.open("rb") as fp:
                            m.size = os.fstat(fp.fileno()).st_size
                            dest.addfile(m, fp)
                    else:
                        dest.addfile(m, src.extractfile(m) if m.isfile() else None)
                if not {"halocta/node-agent", "var/lib/dpkg/status"} <= seen or "halocta/dhcp-sensor" in seen:
                    raise ValueError("require a trusted pre-DHCP site runtime")
                for name, (m, data) in sorted(files.items()):
                    dest.addfile(m, io.BytesIO(data) if data is not None else None)
                with sensor.open("rb") as fp:
                    m = tarfile.TarInfo("halocta/dhcp-sensor")
                    m.mode = 0o755
                    m.size = os.fstat(fp.fileno()).st_size
                    dest.addfile(m, fp)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("install", help="install verified packages into this Jammy build container")
    o = sub.add_parser("overlay", help="merge offline packages with a previous trusted Jammy runtime")
    for arg in ("base", "output", "debs", "agent", "sensor"):
        o.add_argument(arg,type=Path)
    args = p.parse_args()
    if args.command == "overlay":
        overlay(args.base, args.output, packages(args.debs, False), args.agent, args.sensor)
        return
    with tempfile.TemporaryDirectory() as tmp:
        debs = packages(Path(tmp), True)
        subprocess.run(["apt-get", "install", "-y", "--no-install-recommends", *debs],
                       check=True, env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))


if __name__ == "__main__":
    main()
