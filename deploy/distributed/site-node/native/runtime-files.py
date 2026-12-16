"""Strip image provisioning metadata and unused set-id privileges from the site runtime."""
import sys
import tarfile

OMIT = (
    ".dockerenv", "etc/hostname", "etc/hosts", "etc/resolv.conf", "etc/machine-id", "etc/shadow", "etc/shadow-",
    "etc/gshadow", "etc/gshadow-", "etc/ssh", "etc/ssl/private", "root/",
    "usr/share/man/", "var/cache/apt/", "var/lib/apt/lists/",
    "opt/halocta/build/", "var/lib/dpkg/", "var/lib/halocta/", "var/log/", "tmp/", "run/secrets/",
)
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as source:
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as output:
        for entry in source:
            path = entry.name.removeprefix("./")
            if path != "var/lib/dpkg/status" and any(path == item.rstrip("/") or path.startswith(item.rstrip("/") + "/") for item in OMIT):
                continue
            # dpkg recreates the default sites and EAP symlink on a FreeRADIUS
            # package upgrade. The node owns exactly these generated settings.
            if path in ("etc/freeradius/sites-enabled/default", "etc/freeradius/sites-enabled/inner-tunnel"):
                continue
            if path.startswith("etc/freeradius/") and ".dpkg-" in path:
                continue
            if path == "etc/freeradius/mods-enabled/eap":
                if not entry.issym():
                    raise ValueError("Unexpected FreeRADIUS EAP module type")
                entry.pax_headers.pop("linkpath", None)
                entry.linkname = "/var/lib/halocta/radius/mods-enabled/eap"
            if path.startswith("etc/freeradius/certs/") and path.endswith((".pem", ".key", ".p12")):
                continue
            if not (entry.isfile() or entry.isdir() or entry.issym() or entry.islnk()):
                continue
            entry.mode &= ~0o6000
            output.addfile(entry, source.extractfile(entry) if entry.isfile() else None)
        for name, mode in (("tmp", 0o1777), ("root", 0o700), ("var/lib/halocta", 0o755)):
            entry = tarfile.TarInfo(name)
            entry.type = tarfile.DIRTYPE
            entry.mode = mode
            output.addfile(entry)
