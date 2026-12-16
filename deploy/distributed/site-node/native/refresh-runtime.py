"""Rebuild Halocta Auth files in a verified site image or runtime cache."""
import gzip
import io
import os
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath

PROGRAMS = {"node-agent", "auth-sidecar", "tacacsd", "ad-member", "native-ad-members", "native-update", "dhcp-sensor"}
MEMBER = Path(__file__).resolve().parents[1] / "winbind-member.sh"
RADIUS = "etc/freeradius/"


def application_dir(source):
    # The dictionary and links can precede the programs in a Docker export.
    # Identify the packaged application without assuming its previous name.
    with tarfile.open(source, "r|gz") as archive:
        for entry in archive:
            match = re.fullmatch(r"([a-z][a-z0-9_-]{1,31})/node-agent", entry.name.removeprefix("./"))
            if match and entry.isfile() and entry.mode & 0o111:
                return match[1]
    raise ValueError("missing site agent")


def radius_links(app):
    links = {name: name for name in ("clients.conf", "mods-enabled/eap", "mods-enabled/rest", "mods-enabled/restmschap")}
    links["sites-enabled/" + app] = "sites-enabled/default"
    links["sites-enabled/" + app + "-inner-tunnel"] = "sites-enabled/inner-tunnel"
    return {RADIUS + name: f"/var/lib/{app}/radius/{target}" for name, target in links.items()}


def add_program(result, name, path):
    entry = tarfile.TarInfo(name)
    entry.mode = 0o755
    with path.open("rb") as program:
        entry.size = os.fstat(program.fileno()).st_size
        result.addfile(entry, program)


def rebuild(archive, result, app, programs):
    required = {app + "/" + name for name in PROGRAMS}
    links = radius_links(app)
    installed_links = radius_links("halocta")
    storage = ("var/lib/" + app, "var/lib/halocta")
    auxiliary = "opt/" + app + "/"
    pending = set(links)
    dictionary = False
    for entry in archive:
        member = PurePosixPath(entry.name)
        path = str(member)
        if member.is_absolute() or ".." in member.parts:
            raise ValueError("unsafe runtime path")
        # Never retain executables, provisioning tools or site data from the
        # cached application. Recreate only the exact layout consumed at boot.
        if path in (app, "opt/" + app):
            if not entry.isdir():
                raise ValueError("invalid application directory")
            continue
        if path.startswith(app + "/"):
            if path not in required or not entry.isfile() or not entry.mode & 0o111:
                raise ValueError("invalid runtime program " + path)
            required.remove(path)
            continue
        if path.startswith(auxiliary):
            local = path.removeprefix(auxiliary)
            if local not in ("winbind-member.sh", "build") and not local.startswith("build/"):
                raise ValueError("unexpected application file " + path)
            continue
        if any(path == base or path.startswith(base + "/") for base in storage):
            continue
        if app != "halocta" and (path in ("halocta", "opt/halocta") or path.startswith(("halocta/", "opt/halocta/"))):
            raise ValueError("conflicting site application directories")
        if path in links:
            # runtime-files.py also restores EAP after a package update.
            targets = {links[path]}
            if path == RADIUS + "mods-enabled/eap":
                targets.add(installed_links[path])
            if path not in pending or not entry.issym() or entry.linkname not in targets:
                raise ValueError("unexpected RADIUS link " + path)
            pending.remove(path)
            continue
        if path in (RADIUS + "sites-enabled/default", RADIUS + "sites-enabled/inner-tunnel") or path in installed_links:
            raise ValueError("conflicting RADIUS site " + path)
        if path == RADIUS + "dictionary":
            if dictionary or not entry.isfile() or entry.size > 1 << 20:
                raise ValueError("invalid RADIUS dictionary")
            lines = archive.extractfile(entry).read().splitlines(keepends=True)
            include = f"$INCLUDE /var/lib/{app}/radius/dictionary.{app}\n".encode()
            current = b"$INCLUDE /var/lib/halocta/radius/dictionary.halocta\n"
            if lines.count(include) != 1 or (include != current and current in lines):
                raise ValueError("unexpected RADIUS dictionary include")
            lines[lines.index(include)] = current
            data = b"".join(lines)
            entry.size = len(data)
            entry.pax_headers.pop("size", None)
            result.addfile(entry, io.BytesIO(data))
            dictionary = True
            continue
        result.addfile(entry, archive.extractfile(entry) if entry.isfile() else None)
    # Older bases predate the DHCP sensor. Always install the new sensor.
    if required - {app + "/dhcp-sensor"} or pending or not dictionary:
        raise ValueError("incomplete site runtime")
    for name in ("halocta", "opt/halocta", "var/lib/halocta"):
        entry = tarfile.TarInfo(name)
        entry.type, entry.mode = tarfile.DIRTYPE, 0o755
        result.addfile(entry)
    for name, target in installed_links.items():
        entry = tarfile.TarInfo(name)
        entry.type, entry.mode, entry.linkname = tarfile.SYMTYPE, 0o777, target
        result.addfile(entry)
    add_program(result, "opt/halocta/winbind-member.sh", MEMBER)
    for program in sorted(programs):
        add_program(result, "halocta/" + program.name, program)


def refresh(source, output, programs):
    if len(programs) != len(PROGRAMS) or {path.name for path in programs} != PROGRAMS:
        raise ValueError("expected a complete set of site programs")
    app = application_dir(source)
    with tarfile.open(source, "r|gz") as archive, open(output, "xb") as file:
        try:
            with gzip.GzipFile(filename="", fileobj=file, mode="wb", compresslevel=1, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|") as result:
                    rebuild(archive, result, app, programs)
        except Exception:
            Path(output).unlink(missing_ok=True)
            raise


if __name__ == "__main__":
    refresh(sys.argv[1], sys.argv[2], [Path(arg) for arg in sys.argv[3:]])
