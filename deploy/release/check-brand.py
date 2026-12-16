"""Verify product names and paths after assembling the management and site kits."""
from pathlib import Path
import re
import sys
import tarfile

# Check installed payloads, including native programs built by an older toolchain.
retired = re.compile(rb"ray[_. -]*auth|rayportal|ray-wifi:|\bra_(?:sso_|employee\b|desk_|adfs\b)", re.I)


def check(data, source):
    if retired.search(data):
        raise SystemExit(f"Retired product identifier in {source}")


def verify(bundle):
    if bundle.name != "halocta-management":
        raise SystemExit("Unexpected management kit directory")
    for path in bundle.rglob("*"):
        rel = path.relative_to(bundle).as_posix()
        check(rel.encode(), rel)
        if path.is_file() and path.suffix not in {".gz", ".xz", ".bz2", ".deb", ".zip"}:
            check(path.read_bytes(), rel)

    runtime, = (bundle / "packages").glob("native-runtime-*.tar.gz")
    with tarfile.open(runtime, "r|gz") as site:
        for entry in site:
            check(entry.name.encode(), entry.name)
            check(entry.linkname.encode(), entry.name)
            if entry.isfile() and entry.name.removeprefix("./").startswith(("halocta/", "opt/halocta/", "etc/freeradius/")):
                check(site.extractfile(entry).read(), entry.name)


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
