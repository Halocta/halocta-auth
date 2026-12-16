"""Copy only the offline inputs used by the management packager from a trusted base."""
import hashlib
import shutil
import sys
import tarfile
from pathlib import Path


base, output = sys.argv[1:]
root = "halocta-management/"
with tarfile.open(base) as archive:
    sums = {}
    for line in archive.extractfile(root + "SHA256SUMS").read().decode().splitlines():
        checksum, name = line.split(maxsplit=1)
        sums[name.removeprefix("./")] = checksum
    def copy(name):
        member = archive.getmember(root + name)
        if not member.isfile():
            raise ValueError("expected regular input: " + name)
        target = Path(output, name)
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.extractfile(member) as src, target.open("xb") as dest:
            shutil.copyfileobj(src, dest)
        with target.open("rb") as src:
            if hashlib.file_digest(src, "sha256").hexdigest() != sums[name]:
                raise ValueError("input checksum mismatch: " + name)
        return target

    for name in ("compose.yaml", "nginx.conf", "node-software.sql"):
        copy(name)
