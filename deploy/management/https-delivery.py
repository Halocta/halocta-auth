#!/usr/bin/env python3
"""Synchronize the local NGINX TLS listener with its approved Halocta Auth certificate."""
import datetime
from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time


class DeliveryError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


@contextmanager
def checking(code):
    try:
        yield
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise DeliveryError(code) from exc


def run(*args, data=None):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=True, timeout=15).stdout


def exchange(cfg, mode, generation, **fields):
    body = dict(mode=mode, generation=generation, service=cfg["service"], node=cfg["node"],
                verifyName=cfg["verifyName"], **fields)
    reply = run("docker", "exec", "-i", cfg["api"], "/usr/local/bin/admin-api", "https-delivery",
                data=json.dumps(body).encode())
    return json.loads(reply) if reply else None


def observe(cfg, ctx=None):
    context = ctx or ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if ctx is None:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((cfg["address"], cfg["port"]), timeout=3) as sock:
        with context.wrap_socket(sock, server_hostname=cfg["verifyName"]) as tls:
            raw = tls.getpeercert(binary_form=True)
    lines = run("openssl", "x509", "-enddate", "-subject", "-issuer", "-noout", "-nameopt",
                "RFC2253", "-inform", "der", data=raw).decode().splitlines()
    details = dict(line.split("=", 1) for line in lines)
    seconds = ssl.cert_time_to_seconds(details["notAfter"])
    expiry = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).isoformat()
    return hashlib.sha256(raw).hexdigest().upper(), expiry, details["subject"], details["issuer"]


def point(directory, name, target):
    tmp = directory / (name + ".next")
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(target)
    tmp.replace(directory / name)


def reload_proxy(cfg):
    for args in (("-t",), ("-s", "reload")):
        run("docker", "exec", cfg["web"], "nginx", *args)


def install(cfg, directory, plan):
    pem = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", plan["chain"], re.S)
    if len(pem) < 2:
        raise DeliveryError("verify_chain")
    staging = Path(tempfile.mkdtemp(dir=directory, prefix="version-"))
    try:
        (staging / "server.crt").write_text(plan["chain"])
        (staging / "server.key").write_text(plan["key"])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        with checking("verify_chain"):
            context.load_verify_locations(cadata="\n".join(pem[1:]))
        # Also verify the key pair and the leaf fingerprint before changing the listener.
        with checking("verify_key"):
            context.load_cert_chain(staging / "server.crt", staging / "server.key")
        if hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem[0])).hexdigest().upper() != plan["fingerprint"]:
            raise DeliveryError("identity")
        (staging / "issuer.pem").write_text("\n".join(pem[1:])+"\n")
        try:
            ipaddress.ip_address(cfg["verifyName"])
            check = "-verify_ip"
        except ValueError:
            check = "-verify_hostname"
        verify = ("openssl", "verify", "-partial_chain", "-trusted", str(staging/"issuer.pem"), "-purpose", "sslserver")
        with checking("verify_chain"):
            run(*verify, str(staging/"server.crt"))
        with checking("identity"):
            run(*verify, check, cfg["verifyName"], str(staging/"server.crt"))
        (staging / "generation").write_text(str(plan["generation"]))
        previous = os.readlink(directory / "confirmed")
        try:
            point(directory, "current", staging.name)
            with checking("reload"):
                reload_proxy(cfg)
            for _ in range(12):
                try:
                    observed, expiry, subject, issuer = observe(cfg, context)
                    if observed == plan["fingerprint"]:
                        point(directory, "confirmed", staging.name)
                        return observed, expiry, subject, issuer
                except (OSError, subprocess.SubprocessError):
                    pass
                time.sleep(.25)
            raise DeliveryError("handshake")
        except Exception:
            point(directory, "current", previous)
            with checking("reload"):
                reload_proxy(cfg)
            raise
    finally:
        if os.readlink(directory / "current") != staging.name:
            shutil.rmtree(staging)


def sync(cfg, directory):
    verified = directory / "confirmed"
    generation = int((verified / "generation").read_text())
    # Recover an interrupted local switch even while the database is offline.
    if os.readlink(directory / "current") != os.readlink(verified):
        point(directory, "current", os.readlink(verified))
        reload_proxy(cfg)
    observed, expiry, subject, issuer = "", None, "", ""
    try:
        observed, expiry, subject, issuer = observe(cfg)
    except (OSError, subprocess.SubprocessError):
        pass
    plan = exchange(cfg, "plan", generation)
    desired = plan["generation"]
    result = "idle"
    try:
        if desired < generation:
            raise DeliveryError("stale_version")
        if desired:
            if desired != generation or observed != plan["fingerprint"]:
                if not plan.get("chain"):
                    plan = exchange(cfg, "plan", -1)
                    desired = plan["generation"]
                if plan["generation"] < generation:
                    raise DeliveryError("stale_version")
                observed, expiry, subject, issuer = install(cfg, directory, plan)
                generation = plan["generation"]
            result = "applied"
    except Exception as exc:
        try:
            observed, expiry, subject, issuer = observe(cfg)
        except (OSError, subprocess.SubprocessError):
            observed, expiry, subject, issuer = "", None, "", ""
        exchange(cfg, "report", generation, observed=observed, expires=expiry, subject=subject, issuer=issuer,
                 port=cfg["port"], result="failed", attemptedGeneration=desired,
                 failureCode=exc.code if isinstance(exc, DeliveryError) else "delivery")
        raise
    exchange(cfg, "report", generation, observed=observed, expires=expiry, subject=subject, issuer=issuer,
             port=cfg["port"], result=result, attemptedGeneration=desired)
    # Keep the active version and the bootstrap version. Old private keys have no ongoing use.
    for path in directory.glob("version-*"):
        if path.name != os.readlink(verified) and path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)


if __name__ == "__main__":
    os.umask(0o077)
    settings = json.loads(Path(sys.argv[1]).read_text())
    root = Path(settings["directory"])
    with (root / ".sync.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            sync(settings, root)
        except Exception as exc:
            print("HTTPS delivery failed:", type(exc).__name__, file=sys.stderr)
            sys.exit(1)
