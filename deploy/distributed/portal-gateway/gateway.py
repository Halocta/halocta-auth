#!/usr/bin/env python3
"""Linux visitor gateway for Halocta Portal. Owns one nftables client set."""
import argparse
import concurrent.futures
import datetime as dt
import http.server
import ipaddress
import json
import logging
import re
import signal
import ssl
import subprocess
import threading
from time import monotonic
import urllib.error
import urllib.parse
import urllib.request


SET = "inet halocta_guest authorized_v4"
RETURN_SET = "inet halocta_guest authorized_return_v4"
MAX_LOCAL_SECONDS = 3600
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
GATEWAY = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
KEY = re.compile(r"[A-Za-z0-9_-]{32,128}")
TICKET_PATH = re.compile(r"/portal/(?:[a-z0-9][a-z0-9_-]{0,62}\.)?[A-Za-z0-9_-]{32}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def add_portal_options(parser):
    parser.add_argument("--portal", required=True, help="shared HTTPS origin for the gateway API")
    parser.add_argument("--portal-origin", action="append", default=[], metavar="HTTPS_ORIGIN",
                        help="additional HTTPS domain allowed for browser sign-in (repeatable)")


def portal_authority(raw, *, dedicated=False):
    """Validate the entire origin before comparing its DNS name and HTTPS port."""
    if not isinstance(raw, str) or len(raw) > 160 or not re.fullmatch(r"[!-~]+", raw):
        raise ValueError("invalid HTTPS origin")
    url = urllib.parse.urlsplit(raw)
    host, port = url.hostname, url.port
    if url.scheme != "https" or not host or port == 0:
        raise ValueError("expected an HTTPS origin")
    # Reconstruct the authority to reject credentials, paths, empty queries,
    # ambiguous ports and fragments, including separators with no value.
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += ":" + str(port)
    if raw.lower() != "https://" + authority or "%" in host:
        raise ValueError("expected an HTTPS origin without a path")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        if (not all(DNS_LABEL.fullmatch(label) for label in labels)
                or labels[-1].isdigit() or labels[-1].startswith("0x")
                or (dedicated and labels[-1] == "localhost")):
            raise ValueError("invalid portal domain")
        return host, port or 443
    if dedicated:
        raise ValueError("additional portal origins require DNS names")
    return str(address), port or 443


def now():
    return dt.datetime.now(dt.timezone.utc)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class PortalClient:
    def __init__(self, options):
        self.options = options
        self.network = ipaddress.IPv4Network(options.subnet)
        if not GATEWAY.fullmatch(options.id):
            raise ValueError("provide a gateway ID")
        self.login_origins = {portal_authority(options.portal)}
        for raw in getattr(options, "portal_origin", ()):
            self.login_origins.add(portal_authority(raw, dedicated=True))
        with open(options.key_file, encoding="ascii") as file:
            self.key = file.read(128 + 2).strip()
        if not KEY.fullmatch(self.key):
            raise ValueError("use the gateway-specific service key")
        tls = ssl.create_default_context(cafile=options.ca)
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls), NoRedirect()
        )
        self.base = options.portal + "/portal/api/gateways/" + options.id
        self.active = {}
        self.entry = ""

    def api(self, resource, method="GET", body=None):
        headers = {"Authorization": "Bearer " + self.key, "Content-Type": "application/json"}
        if resource == "/grants" and self.entry:
            headers["X-Halocta-Gateway-Entry"] = self.entry
        request = urllib.request.Request(
            self.base + resource,
            method=method,
            headers=headers,
            data=json.dumps(body).encode() if body is not None else None,
        )
        with self.opener.open(request, timeout=5) as response:
            if response.status == 204:
                return None
            max_bytes = 1 << 20
            payload = response.read(max_bytes + 1)
            if len(payload) > max_bytes:
                raise ValueError("portal response too large")
            return json.loads(payload)

    def address(self, ip):
        address = ipaddress.IPv4Address(ip)
        if address not in self.network or address in (self.network.network_address, self.network.broadcast_address):
            raise ValueError("address outside guest subnet")
        return str(address)

    def login(self, ip, mac):
        result = self.api("/sessions", "POST", {"ip": ip, "mac": mac})
        url = result["login_url"]
        if not isinstance(url, str):
            raise ValueError("unexpected login URL")
        origin, prefix, ticket = url.partition("/portal/")
        if not TICKET_PATH.fullmatch(prefix + ticket) or portal_authority(origin) not in self.login_origins:
            raise ValueError("unexpected login URL")
        return url

    def run(self, stopped):
        while not stopped.is_set():
            try:
                self.sync()
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                logging.warning("Portal grant update failed; installed grants expire locally")
            stopped.wait(2)


class Gateway(PortalClient):
    def __init__(self, options):
        super().__init__(options)
        self.refresh_at = None
        if ipaddress.IPv4Address(options.bind) not in self.network:
            raise ValueError("the listener must bind to a guest subnet address")

    def neighbors(self, ip=None):
        address_filter = ["to", ip] if ip else []
        result = subprocess.run(
            ["ip", "-j", "neigh", "show", *address_filter, "dev", self.options.interface],
            capture_output=True, check=True, timeout=3,
        )
        neighbors = {}
        for entry in json.loads(result.stdout):
            mac = entry.get("lladdr", "").lower()
            if "FAILED" in entry.get("state", []) or "INCOMPLETE" in entry.get("state", []):
                continue
            if MAC.fullmatch(mac) and mac != "00:00:00:00:00:00" and not (int(mac[:2], 16) & 1):
                neighbors[entry["dst"]] = mac
        return neighbors

    def start(self, ip):
        ip = self.address(ip)
        mac = self.neighbors(ip).get(ip)
        if mac is None:
            raise ValueError("guest MAC is not visible on this interface")
        return self.login(ip, mac)

    def replace_firewall_set(self, entries):
        commands = [f"flush set {SET}", f"flush set {RETURN_SET}"]
        installed_at = now()
        refresh_at = None
        elements = []
        return_addresses = {}
        for ip, mac, expires in entries.values():
            remaining = int((expires - installed_at).total_seconds())
            if remaining > MAX_LOCAL_SECONDS:
                remaining = MAX_LOCAL_SECONDS
                # Renew capped entries halfway through their local lifetime,
                # but only after a successful poll of the site's grants.
                if refresh_at is None:
                    refresh_at = monotonic() + MAX_LOCAL_SECONDS // 2
            if remaining > 0:
                elements.append(f"{ip} . {mac} timeout {remaining}s")
                return_addresses[ip] = max(remaining, return_addresses.get(ip, 0))
        if elements:
            commands.append(f"add element {SET} {{ " + ", ".join(elements) + " }")
            commands.append(f"add element {RETURN_SET} {{ " + ", ".join(
                f"{ip} timeout {remaining}s" for ip, remaining in return_addresses.items()
            ) + " }")
        subprocess.run(["nft", "-f", "-"], input="\n".join(commands) + "\n", text=True, check=True, timeout=5)
        self.active = {key: binding for key, binding in entries.items() if binding[2] - installed_at >= dt.timedelta(seconds=1)}
        self.refresh_at = refresh_at

    def sync(self):
        try:
            response = self.api("/grants")
        except urllib.error.HTTPError as error:
            if error.code in (401, 403):
                self.replace_firewall_set({})
            raise
        desired = {}
        pending = []
        checked_at = now()
        neighbors = self.neighbors() if response["grants"] else {}
        for record in response["grants"]:
            ip, mac = self.address(record["ip"]), record["mac"]
            grant_id = record["id"]
            if not MAC.fullmatch(mac) or not TICKET_PATH.fullmatch("/portal/" + grant_id):
                raise ValueError("invalid persisted grant")
            expires = dt.datetime.fromisoformat(record["expires_at"])
            if (expires - checked_at).total_seconds() < 2 or neighbors.get(ip) != mac:
                continue
            binding = (ip, mac, expires)
            if not record["applied"]:
                pending.append(grant_id)
            desired[grant_id] = binding
        if desired != self.active or (self.refresh_at is not None and monotonic() >= self.refresh_at):
            self.replace_firewall_set(desired)
        unconfirmed = []
        for index, grant_id in enumerate(pending):
            binding = self.active.get(grant_id)
            if not binding or binding[2] - now() < dt.timedelta(seconds=1):
                unconfirmed.append(grant_id)
                continue
            try:
                self.api("/grants/" + grant_id, "PUT")
            except (OSError, ValueError):
                unconfirmed.extend(pending[index:])
                break
        if unconfirmed:
            for grant_id in unconfirmed:
                desired.pop(grant_id, None)
            self.replace_firewall_set(desired)
            logging.warning("Removed tentative grants without a confirmed acknowledgement")


class Server(http.server.HTTPServer):
    def __init__(self, gateway, handler=None):
        self.gateway = gateway
        self.workers = concurrent.futures.ThreadPoolExecutor(max_workers=16)
        self.slots = threading.BoundedSemaphore(16)
        super().__init__((gateway.options.bind, gateway.options.port), handler or Handler)
        if handler is None:
            self.gateway.entry = f"http://{self.server_address[0]}:{self.server_port}/"

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        self.workers.submit(self.handle_client, request, address)

    def handle_client(self, request, address):
        try:
            request.settimeout(7)
            self.finish_request(request, address)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
            self.slots.release()

    def server_close(self):
        super().server_close()
        self.workers.shutdown()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            url = self.server.gateway.start(self.client_address[0])
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            self.send_error(503, "Guest sign-in is temporarily unavailable")
            return
        self.send_response(303)
        self.send_header("Location", url)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--id", required=True)
    add_portal_options(parser)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--ca", help="CA certificate for the site portal")
    parser.add_argument("--interface", required=True)
    parser.add_argument("--subnet", required=True)
    parser.add_argument("--bind", required=True, help="gateway's address on the guest subnet")
    parser.add_argument("--port", type=int, default=8800)
    gateway = Gateway(parser.parse_args())
    gateway.replace_firewall_set({})
    stopped = threading.Event()
    worker = threading.Thread(target=gateway.run, args=(stopped,))
    worker.start()

    def shutdown(_signal, _frame):
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, shutdown)
        with Server(gateway) as server:
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stopped.set()
        worker.join()
        gateway.replace_firewall_set({})


if __name__ == "__main__":
    main()
