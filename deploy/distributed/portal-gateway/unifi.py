#!/usr/bin/env python3
"""UniFi Network External Portal Server adapter for one guest subnet and site."""
import argparse
import datetime as dt
import hashlib
import http.server
import ipaddress
import json
import logging
import os
import re
import signal
import sqlite3
import ssl
import threading
import urllib.parse
import urllib.request
import uuid

from gateway import MAC, TICKET_PATH, NoRedirect, PortalClient, Server, add_portal_options


def identifier(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value.lower():
        raise ValueError("expected a UniFi UUID")
    return value


def timestamp(value):
    t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("timezone missing")
    return t


def now():
    return dt.datetime.now(dt.timezone.utc)


class Network:
    """Only the local console URL is configured. Never use a URL from a client."""

    def __init__(self, options):
        parsed = urllib.parse.urlsplit(options.api)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.query or parsed.fragment or parsed.path.rstrip("/") not in
                ("/proxy/network/integration", "/integration")):
            raise ValueError("expected a local UniFi Network integration HTTPS base URL")
        self.base = options.api.rstrip("/") + "/v1/sites/" + identifier(options.site_id) + "/clients"
        with open(options.api_key_file, encoding="ascii") as f:
            self.key = f.read(1025).strip()
        if not re.fullmatch(r"[!-~]{1,1024}", self.key):
            raise ValueError("invalid API key file")
        tls = ssl.create_default_context(cafile=options.api_ca)
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls), NoRedirect()
        )

    def request(self, path, body=None):
        req = urllib.request.Request(self.base + path,
            headers={"X-API-KEY": self.key, "Content-Type": "application/json"},
            data=json.dumps(body).encode() if body is not None else None)
        with self.opener.open(req, timeout=5) as response:
            data = response.read(262145)
            if len(data) > 262144:
                raise ValueError("oversized Network API response")
            return json.loads(data) if data else None

    def lookup(self, mac, ip):
        if not isinstance(mac, str) or not MAC.fullmatch(mac) or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            raise ValueError("invalid station address")
        result = self.request("?" + urllib.parse.urlencode({"filter": f"macAddress.eq('{mac}')"}))
        rows = result["data"]
        if len(rows) != 1 or result.get("totalCount", 1) != 1 or rows[0]["macAddress"].lower() != mac:
            raise ValueError("unique connected client required")
        client = identifier(rows[0]["id"])
        return client, self.details(client, mac, ip)

    def details(self, client, mac, ip):
        info = self.request("/" + identifier(client))
        access = info["access"]
        if (info["id"] != client or info["macAddress"].lower() != mac or info["ipAddress"] != ip
                or access["type"] != "GUEST" or not isinstance(access["authorized"], bool)):
            raise ValueError("guest does not match the connection")
        return access

    def action(self, client, minutes=None):
        body = {"action": "UNAUTHORIZE_GUEST_ACCESS"}
        if minutes is not None:
            if not 1 <= minutes <= 1000000:
                raise ValueError("invalid guest duration")
            body = {"action": "AUTHORIZE_GUEST_ACCESS", "timeLimitMinutes": minutes}
        self.request("/" + identifier(client) + "/actions", body)


class Adapter(PortalClient):
    def __init__(self, options):
        super().__init__(options)
        self.network_api = Network(options)
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", options.site_name):
            raise ValueError("invalid site name")
        self.path = "/guest/s/" + options.site_name + "/"
        ipaddress.IPv4Address(options.bind)
        # The poller is the sole user of the local ledger. Keep a digest, not a
        # login ticket, and never revoke a session with a different start time.
        self.db = sqlite3.connect(options.state_file, check_same_thread=False)
        self.db.execute("""CREATE TABLE IF NOT EXISTS owned
          (grant_hash TEXT PRIMARY KEY, client TEXT, mac TEXT, ip TEXT, started TEXT, expires TEXT)""")
        # Kept separately so existing ledgers and their rollback path are unchanged.
        self.db.execute("""CREATE TABLE IF NOT EXISTS provisional
          (grant_hash TEXT PRIMARY KEY, started TEXT NOT NULL)""")

    def start(self, peer, target):
        ip = self.address(peer)
        url = urllib.parse.urlsplit(target)
        if url.scheme or url.netloc or url.path != self.path:
            raise ValueError("unexpected landing path")
        params = urllib.parse.parse_qs(url.query, keep_blank_values=True, max_num_fields=32)
        if len(params.get("id", [])) != 1:
            raise ValueError("expected one guest identifier")
        mac = params["id"][0].lower()
        _, access = self.network_api.lookup(mac, ip)
        if access["authorized"]:
            raise ValueError("already online")
        return self.login(ip, mac)

    def release(self, row):
        digest, client, mac, ip, started, expires = row
        if timestamp(expires) > now():
            access = self.network_api.details(client, mac, ip)
            if access["authorized"] and access["authorization"]["authorizedAt"] == started:
                self.network_api.action(client)
        with self.db:
            self.db.execute("DELETE FROM owned WHERE grant_hash=?", (digest,))
            self.db.execute("DELETE FROM provisional WHERE grant_hash=?", (digest,))

    def finish_provisional(self, row, grant):
        digest, client, mac, ip, started, expires = row
        deadline = timestamp(grant["expires_at"])
        minutes = int(((deadline - now()).total_seconds() - 5) // 60)
        if minutes > 1:
            # Do not take over an independently renewed or reassigned client.
            access = self.network_api.details(client, mac, ip)
            if (not access["authorized"] or access["authorization"]["authorizedAt"] != started
                    or access["authorization"]["expiresAt"] != expires or timestamp(expires) <= now()):
                return
            self.network_api.action(client, minutes)
            access = self.network_api.details(client, mac, ip)
            auth = access["authorization"]
            if not access["authorized"] or not now() < timestamp(auth["expiresAt"]) <= deadline:
                raise ValueError("UniFi extension not confirmed")
            started, expires = auth["authorizedAt"], auth["expiresAt"]
            timestamp(started)
        with self.db:
            self.db.execute("UPDATE owned SET started=?,expires=? WHERE grant_hash=?", (started, expires, digest))
            self.db.execute("DELETE FROM provisional WHERE grant_hash=?", (digest,))

    def apply(self, digest, grant):
        ip, mac = self.address(grant["ip"]), grant["mac"]
        deadline = timestamp(grant["expires_at"])
        client, access = self.network_api.lookup(mac, ip)
        provisional = "access_until" in grant
        if provisional:
            if deadline <= now() + dt.timedelta(seconds=5):
                return
            deadline = timestamp(grant["access_until"])
        # UniFi accepts whole minutes. Never round up beyond the Portal grant.
        minutes = int(((deadline - now()).total_seconds() - 5) // 60)
        if minutes < 1 or access["authorized"]:
            return
        if provisional:
            minutes = 1
        self.network_api.action(client, minutes)
        try:
            access = self.network_api.details(client, mac, ip)
            auth = access["authorization"]
            if not access["authorized"] or not now() < timestamp(auth["expiresAt"]) <= deadline:
                raise ValueError("guest authorization not confirmed")
            started = auth["authorizedAt"]
            timestamp(started)
            with self.db:
                self.db.execute("INSERT INTO owned VALUES (?,?,?,?,?,?)",
                                (digest, client, mac, ip, started, auth["expiresAt"]))
                if provisional:
                    self.db.execute("INSERT INTO provisional VALUES (?,?)", (digest, started))
            self.api("/grants/" + grant["id"], "PUT")
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            # No positive Portal acknowledgement without confirmed activation.
            if provisional:
                row = self.db.execute("SELECT * FROM owned WHERE grant_hash=?", (digest,)).fetchone()
                if row:
                    self.release(row)
            else:
                self.network_api.action(client)
            raise

    def sync(self):
        grants = self.api("/grants")["grants"]
        if not isinstance(grants, list):
            raise ValueError("invalid grant list")
        desired = {}
        for grant in grants:
            if not TICKET_PATH.fullmatch("/portal/" + grant["id"]) or not isinstance(grant["applied"], bool):
                raise ValueError("invalid grant")
            desired[hashlib.sha256(grant["id"].encode()).hexdigest()] = grant
        for row in self.db.execute("SELECT * FROM owned").fetchall():
            grant = desired.get(row[0])
            if (grant is None or not grant["applied"] or (grant["mac"], grant["ip"]) != row[2:4]
                    or timestamp(row[5]) <= now() or timestamp(grant["expires_at"]) < timestamp(row[5])):
                try:
                    self.release(row)
                except (OSError, ValueError, KeyError, TypeError):
                    logging.warning("Could not confirm UniFi release; retrying until local expiration")
            elif self.db.execute("SELECT 1 FROM provisional WHERE grant_hash=? AND started=?",
                                 (row[0], row[4])).fetchone():
                try:
                    self.finish_provisional(row, grant)
                except (OSError, ValueError, KeyError, TypeError):
                    logging.warning("Could not confirm UniFi extension; retaining the initial time limit")
        for digest, grant in desired.items():
            if grant["applied"] or self.db.execute("SELECT 1 FROM owned WHERE grant_hash=?", (digest,)).fetchone():
                continue
            try:
                self.apply(digest, grant)
            except (OSError, ValueError, KeyError, TypeError):
                logging.warning("Could not confirm a UniFi guest grant")


class Landing(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            login = self.server.gateway.start(self.client_address[0], self.path)
        except (OSError, ValueError, KeyError, TypeError):
            self.send_error(403, "Unable to verify the guest connection")
            return
        self.send_response(303)
        self.send_header("Location", login)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_portal_options(parser)
    for name in ("id", "key-file", "subnet", "bind", "cert", "tls-key",
                 "api", "site-id", "api-key-file", "state-file"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--port", type=int, default=9445)
    parser.add_argument("--ca", help="CA for the shared Portal")
    parser.add_argument("--api-ca", help="CA for the UniFi console")
    parser.add_argument("--site-name", default="default")
    options = parser.parse_args()
    os.umask(0o077)
    adapter = Adapter(options)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(options.cert, options.tls_key)
    stopped = threading.Event()

    def stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    with Server(adapter, Landing) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        worker = threading.Thread(target=adapter.run, args=(stopped,))
        worker.start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stopped.set()
            worker.join()
            adapter.db.close()


if __name__ == "__main__":
    main()
