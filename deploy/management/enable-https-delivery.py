#!/usr/bin/env python3
"""Enable local pull-based delivery for the management web service in a Halocta Auth Compose installation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time


def run(*args):
    return subprocess.check_output(args, timeout=90)


def fingerprint(port, name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        with ctx.wrap_socket(sock, server_hostname=name) as tls:
            return hashlib.sha256(tls.getpeercert(binary_form=True)).digest()


def enable(args):
    os.umask(0o077)
    base = Path.cwd()
    root = base / "https-managed"
    compose = ["docker", "compose", "-p", args.project]
    effective = json.loads(run(*compose, "config", "--format", "json"))["services"]
    container = lambda service: run("docker", "inspect", "--format", "{{.Name}}",
                                     run(*compose, "ps", "-q", service).decode().strip()).decode().strip().lstrip("/")
    settings = dict(api=container("api"), web=container("web"), service=args.group, node=args.node,
                    verifyName=args.name, address="127.0.0.1", port=args.port, directory=str(root))
    override = base / "compose.override.yaml"
    before = override.read_bytes() if override.exists() else b"services:\n"
    marker = b"  # Halocta Auth managed HTTPS delivery\n"
    if marker not in before:
        mounts = effective["web"]["volumes"]
        src = {v["target"]:Path(v["source"]) for v in mounts if v["type"]=="bind"}
        remaining = [v for v in mounts if v["target"] not in ("/etc/nginx/tls/server.crt","/etc/nginx/tls/server.key")]
        cert, key = (src["/etc/nginx/tls/"+s] for s in ("server.crt", "server.key"))
        # The existing override can contain other services. Avoid shadowing web configuration.
        import yaml
        prior = yaml.safe_load(before) or {}
        if list(prior)[-1:] != ["services"] or "web" in (prior["services"] or {}):
            raise ValueError("merge the managed web mount into the existing web override first")
        expected = fingerprint(args.port, args.name)
        if root.exists():
            raise ValueError("managed TLS directory already exists; inspect the previous installation")
        orig = root / "bootstrap"
        orig.mkdir(parents=True,mode=0o700)
        for source,name in ((cert,"server.crt"),(key,"server.key")):
            shutil.copyfile(source,orig/name)
        (orig/"generation").write_text("0")
        for name in ("current","confirmed"):
            (root/name).symlink_to("bootstrap")
        for name in ("server.crt","server.key"):
            (root/name).symlink_to("current/"+name)
        remaining.append(dict(type="bind",source=str(root),target="/etc/nginx/tls",read_only=True))
        # Compose supports JSON as inline YAML and !override replaces the old individual bind mounts.
        new = before.rstrip()+b"\n"+marker+b"  web:\n    volumes: !override "+json.dumps(remaining).encode()+b"\n"
        def replace_override(data):
            with tempfile.NamedTemporaryFile(dir=base,delete=False) as f:
                f.write(data)
            os.replace(f.name,override)
        previously_existed = override.exists()
        try:
            replace_override(new)
            run(*compose,"config","-q")
            run(*compose,"up","-d","--no-deps","web")
            for _ in range(15):
                try:
                    if fingerprint(args.port,args.name)==expected:
                        break
                except OSError:
                    pass
                time.sleep(1)
            else:
                raise ValueError("could not verify the original listener certificate")
        except Exception:
            if previously_existed:
                replace_override(before)
            else:
                override.unlink()
            run(*compose,"up","-d","--no-deps","web")
            shutil.rmtree(root)
            raise
    bindir = Path("/usr/local/lib/halocta")
    bindir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(Path(__file__).with_name("https-delivery.py"),bindir/"https-delivery.py")
    conf = Path("/etc/halocta-management")
    conf.mkdir(mode=0o700,exist_ok=True)
    (conf/"https-delivery.json").write_text(json.dumps(settings))
    units = Path("/etc/systemd/system")
    (units/"halocta-https-delivery.service").write_text(
        "[Unit]\nDescription=Apply Halocta Auth management HTTPS certificate\nAfter=docker.service\n"
        "[Service]\nType=oneshot\nUMask=0077\nExecStart=/usr/bin/python3 /usr/local/lib/halocta/https-delivery.py /etc/halocta-management/https-delivery.json\n")
    (units/"halocta-https-delivery.timer").write_text(
        "[Unit]\nDescription=Check Halocta Auth management HTTPS certificate\n[Timer]\nOnBootSec=30s\n"
        "OnUnitInactiveSec=60s\nAccuracySec=5s\n[Install]\nWantedBy=timers.target\n")
    run("systemctl","daemon-reload")
    run("systemctl","start","halocta-https-delivery.service")
    run("systemctl","enable","--now","halocta-https-delivery.timer")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name",required=True,help="DNS name or IP to verify on every certificate")
    parser.add_argument("--group",default="management-https")
    parser.add_argument("--node",default=socket.gethostname())
    parser.add_argument("--project",default="halocta-control")
    parser.add_argument("--port",type=int,default=443)
    enable(parser.parse_args())
