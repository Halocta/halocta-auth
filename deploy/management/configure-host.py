"""Record address settings for Compose on fresh installation and legacy upgrade."""
import ipaddress
import os
import re
import ssl
import secrets
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile

env = Path(".env")
text = env.read_text()
saved = dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))
cert = Path("tls/server.crt")
host = os.environ.get("HALOCTA_PUBLIC_HOST") or saved.get("HALOCTA_PUBLIC_HOST")
if not host and cert.exists():
    # Legacy offline bundles used a single management TLS SAN.
    names = ssl._ssl._test_decode_cert(str(cert)).get("subjectAltName", [])
    host = next((value for kind, value in names if kind in ("DNS", "IP Address")), None)
    if not host:
        raise SystemExit("Specify HALOCTA_PUBLIC_HOST matching the existing server certificate.")
host = host or "localhost"
try:
    address = ipaddress.ip_address(host)
except ValueError:
    if len(host) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label) for label in host.split(".")):
        raise SystemExit("Expected a DNS name or IP address in HALOCTA_PUBLIC_HOST.")
    san, url_host = "DNS:" + host, host
else:
    san = "IP:" + str(address)
    url_host = "[" + host + "]" if address.version == 6 else host

values = {"HALOCTA_PUBLIC_HOST": host, "HALOCTA_URL_HOST": url_host}
if "API_DB_PASSWORD" not in saved:
    values["API_DB_PASSWORD"] = secrets.token_hex(32)
elif not re.fullmatch(r"[0-9a-f]{64}", saved["API_DB_PASSWORD"]):
    raise SystemExit("Expected a 32-byte hex API_DB_PASSWORD in .env")
key_dir = Path("secrets")
key_dir.mkdir(mode=0o700, exist_ok=True)
if key_dir.is_symlink() or stat.S_IMODE(key_dir.stat().st_mode) != 0o700:
    raise SystemExit("Expected a private mode-0700 secrets directory")
key_file = key_dir / "storage-key"
key = saved.get("STORAGE_KEY")
if key is None and not key_file.exists():
    key = values["STORAGE_KEY"] = secrets.token_hex(32)
if not re.fullmatch(r"[0-9a-f]{64}", key or ""):
    raise SystemExit("Restore the matching STORAGE_KEY in .env")
if key_file.exists() and (key_file.is_symlink() or key_file.read_text() != key):
    raise SystemExit("Existing storage key differs from .env")
for name, default in (("WEB_PORT", "443"), ("SSO_PORT", "9443")):
    port = os.environ.get(name) or saved.get(name, default)
    if not port.isascii() or not port.isdigit() or not 0 < int(port) < 65536:
        raise SystemExit("Invalid " + name)
    values[name] = str(int(port))
for name in ("WEB_BIND", "SSO_BIND"):
    bind = os.environ.get(name) or saved.get(name) or ("0.0.0.0" if cert.exists() else "127.0.0.1")
    ip = ipaddress.ip_address(bind.strip("[]"))
    values[name] = "[" + str(ip) + "]" if ip.version == 6 else str(ip)
# Compose publishes these as separate services. Matching public ports behind
# an external proxy are fine, but overlapping host listeners cannot start.
web, sso = (ipaddress.ip_address(values[k].strip("[]")) for k in ("WEB_BIND", "SSO_BIND"))
if values["WEB_PORT"] == values["SSO_PORT"] and web.version == sso.version and (
        web == sso or web.is_unspecified or sso.is_unspecified):
    raise SystemExit("WEB_BIND:WEB_PORT and SSO_BIND:SSO_PORT overlap. Use separate host listeners before proxying public domains.")
# Avoid sourcing .env as shell code. Keep passwords, comments and unrelated
# Compose settings. Atomic replace retains a mode-0600 file even after retry.
lines = [line for line in text.splitlines() if line.split("=", 1)[0] not in values]
with NamedTemporaryFile(mode="w", dir=".", delete=False) as stage:
    stage.write("\n".join(lines + [k + "=" + v for k, v in values.items()]) + "\n")
os.replace(stage.name, env)
# PostgreSQL runs under an image-specific UID. Only this file is bind-mounted.
# Its parent is mode 0700 on the host. Write and publish the entire key atomically.
if not key_file.exists():
    with NamedTemporaryFile(mode="w", dir=key_dir, delete=False) as stage:
        stage.write(key)
    os.chmod(stage.name, 0o444)
    os.replace(stage.name, key_file)
probe = values["WEB_BIND"].strip("[]")
if probe == "0.0.0.0":
    probe = "127.0.0.1"
if probe == "::":
    probe = "::1"
if ":" in probe:
    probe = "[" + probe + "]"
print(host, san, url_host, values["WEB_PORT"], probe)
