"""Offline checks for browser redirects and the Linux gateway's grant lifetime."""
import argparse
import datetime as dt
import subprocess
import unittest
import urllib.error
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, mock_open, patch

import gateway


IP = "192.0.2.7"
MAC = "02:00:00:00:01:02"
TOKEN = "global." + "Z" * 32
START = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)


class PortalRedirectTest(unittest.TestCase):
    def client(self, *args):
        parser = argparse.ArgumentParser()
        gateway.add_portal_options(parser)
        options = parser.parse_args(args, SimpleNamespace(key_file="test.key", id="east",
                                                         subnet="192.0.2.0/24", ca=None))
        with patch("builtins.open", mock_open(read_data="k" * 48)):
            client = gateway.PortalClient(options)
        client.api = Mock()
        return client

    def test_redirects_are_separate_from_gateway_api(self):
        client = self.client("--portal", "https://192.0.2.1:8443",
                             "--portal-origin", "https://Office.local:443",
                             "--portal-origin", "https://visitors.example:8843")
        for origin in ("https://192.0.2.1:8443", "https://office.local",
                       "https://OFFICE.local:443", "https://visitors.example:8843"):
            url = origin + "/portal/" + TOKEN
            client.api.return_value = {"login_url": url}
            self.assertEqual(client.login(IP, MAC), url)
            self.assertEqual(client.base, "https://192.0.2.1:8443/portal/api/gateways/east")
            client.api.assert_called_with("/sessions", "POST", {"ip": IP, "mac": MAC})

    def test_redirects_require_allowed_host_and_port_and_exact_ticket(self):
        for client in (self.client("--portal", "https://shared.example"),
                       self.client("--portal", "https://shared.example",
                                   "--portal-origin", "https://office.local:8443")):
            invalid = [origin + "/portal/" + TOKEN for origin in (
                "http://shared.example", "https://other.local", "https://office.local",
                "https://office.local:8444", "https://office.local:08443", "https://office.local:",
                "https://office.local.example:8443", "https://a.office.local:8443",
                "https://user@shared.example", "https://office.local:8443@shared.example",
                "https://shared.example%2e", "https://shared.\nexample", "https://shared.example?",
            )]
            invalid.extend(["https://shared.example/portal/" + TOKEN + suffix
                            for suffix in ("?", "#", "?ticket=second", "/qr", "\r\nX-Header: a")])
            if len(client.login_origins) == 1:
                invalid.append("https://office.local:8443/portal/" + TOKEN)
            for url in invalid:
                with self.subTest(url=url), self.assertRaises(ValueError):
                    client.api.return_value = {"login_url": url}
                    client.login(IP, MAC)

    def test_dedicated_origins_are_dns_only(self):
        for raw in ("http://office.local", "office.local", "https://office.local/",
                    "https://guest.local?x", "https://host:0", "https://host:65536", "https://host:00443",
                    "https://192.0.2.1", "https://[::1]", "https://127.1", "https://0x7f000001",
                    "https://localhost", "https://guest.localhost", "https://*.guest.local",
                    "https://user@host", "https://guest.local\r\n", "https://guest.local#",
                    "https://guest..local", "https://guest_lan"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.client("--portal", "https://shared.example", "--portal-origin", raw)


class GatewayTest(unittest.TestCase):
    def setUp(self):
        options = SimpleNamespace(portal="https://guest.example", key_file="test.key",
                                  id="east", subnet="192.0.2.0/24", bind="192.0.2.1", ca=None)
        with patch("builtins.open", mock_open(read_data="k" * 48)):
            self.client = gateway.Gateway(options)
        self.grant = dict(ip=IP, mac=MAC, id=TOKEN, applied=False,
                          expires_at=(START + dt.timedelta(hours=2)).isoformat())
        self.grants = [self.grant]
        self.client.neighbors = Mock(return_value={IP: MAC})
        self.client.api = Mock(side_effect=self.portal)
        mocks = ExitStack()
        self.addCleanup(mocks.close)
        self.nft = mocks.enter_context(patch("gateway.subprocess.run"))
        self.elapsed = 0
        mocks.enter_context(patch("gateway.monotonic", side_effect=lambda: self.elapsed))
        mocks.enter_context(patch("gateway.now", side_effect=lambda: START + dt.timedelta(seconds=self.elapsed)))

    def portal(self, path, method="GET"):
        if path == "/grants":
            return {"grants": self.grants}
        self.assertEqual((path, method), ("/grants/" + TOKEN, "PUT"))
        self.assertFalse(self.grant["applied"], "a renewal must not acknowledge the grant twice")
        self.grant["applied"] = True

    def poll(self, seconds):
        self.elapsed = seconds
        self.client.sync()

    def assert_rules(self, writes, lifetime):
        self.assertEqual(self.nft.call_count, writes)
        self.assertEqual(self.nft.call_args.args[0], ["nft", "-f", "-"])
        commands = [f"flush set {gateway.SET}", f"flush set {gateway.RETURN_SET}"]
        if lifetime:
            commands += [
                f"add element {gateway.SET} {{ {IP} . {MAC} timeout {lifetime}s }}",
                f"add element {gateway.RETURN_SET} {{ {IP} timeout {lifetime}s }}",
            ]
        self.assertEqual(self.nft.call_args.kwargs["input"].splitlines(), commands)

    def test_two_hour_grant_renews_then_stops_at_site_expiry(self):
        self.poll(0)
        self.assertTrue(self.grant["applied"])
        self.poll(1799)
        self.assert_rules(1, 3600)
        self.poll(1800)
        self.assert_rules(2, 3600)
        self.poll(3602)
        self.assert_rules(3, 3598)
        self.poll(6000)
        self.assert_rules(3, 3598)
        self.poll(7200)
        self.assert_rules(4, 0)

    def test_short_grant_never_extends(self):
        self.grant["expires_at"] = (START + dt.timedelta(seconds=1900)).isoformat()
        self.poll(0)
        self.poll(1800)
        self.assert_rules(1, 1900)
        self.poll(1901)
        self.assert_rules(2, 0)

    def test_outage_does_not_renew_but_reconnecting_restores_remaining_time(self):
        self.poll(0)
        self.client.api.side_effect = TimeoutError("site unavailable")
        for elapsed in (1800, 3601):
            with self.assertRaises(TimeoutError):
                self.poll(elapsed)
        self.assert_rules(1, 3600)
        self.client.api.side_effect = self.portal
        self.poll(3900)
        self.assert_rules(2, 3300)

    def test_failed_firewall_refresh_is_retried_next_poll(self):
        self.poll(0)
        self.nft.side_effect = subprocess.TimeoutExpired("nft", 5)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.poll(1800)
        self.nft.side_effect = None
        self.poll(1802)
        self.assert_rules(3, 3600)

    def test_revocation_clears_both_sets_and_cancels_renewal(self):
        self.poll(0)
        self.poll(1800)
        self.grants.clear()
        self.poll(1802)
        self.assert_rules(3, 0)
        self.poll(4000)
        self.assert_rules(3, 0)

    def test_gateway_credentials_revoked(self):
        self.poll(0)
        self.client.api.side_effect = urllib.error.HTTPError("/grants", 403, "denied", {}, None)
        with self.assertRaises(urllib.error.HTTPError):
            self.poll(1800)
        self.assert_rules(2, 0)
