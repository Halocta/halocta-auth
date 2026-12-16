"""Offline integration checks for the UniFi guest adapter."""
import argparse
import datetime as dt
import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import Mock

import unifi

CLIENT = "13c04d47-e248-4094-b1ef-b5784eb50b67"
SITE = "8c3aa266-2d91-4db5-b9e6-00b8b88db8cc"
MAC = "02:00:00:00:01:02"
IP = "192.0.2.7"
TOKEN = "global." + "Z" * 32
TARGET = "/guest/s/default/?id=" + MAC + "&url=https://ignored.example"


class AdapterTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        key = Path(folder.name) / "key"
        key.write_text("k" * 48)
        self.options = argparse.Namespace(portal="https://guest.example", key_file=key, id="ap01",
            subnet="192.0.2.0/24", bind="192.0.2.3", ca=None, api_ca=None, site_id=SITE,
            site_name="default", api="https://network.example/proxy/network/integration",
            api_key_file=key, state_file=str(Path(folder.name) / "state.db"))
        self.client = dict(id=CLIENT, macAddress=MAC, ipAddress=IP, access=dict(type="GUEST", authorized=False))
        self.grant = dict(id=TOKEN, mac=MAC, ip=IP, applied=False,
            expires_at=(unifi.now()+dt.timedelta(seconds=600)).isoformat())
        self.actions = []
        self.grants = [self.grant]
        self.adapter = self.instance()

    def instance(self):
        a = unifi.Adapter(self.options)
        self.addCleanup(a.db.close)
        a.network_api.request = Mock(side_effect=self.control)
        a.api = Mock(side_effect=self.portal)
        return a

    def portal(self, path, method="GET", body=None):
        if path == "/grants":
            return {"grants":self.grants}
        if path == "/grants/" + TOKEN:
            self.assertEqual(method, "PUT")
            self.assertTrue(self.client["access"]["authorized"])
            self.grant["applied"] = True
            return None
        self.assertEqual((path,method,body),("/sessions","POST",{"ip":IP,"mac":MAC}))
        return {"login_url":"https://guest.example/portal/" + TOKEN}

    def control(self, path, body=None):
        if path.startswith("?"):
            if urllib.parse.parse_qs(path[1:])["filter"] != [f"macAddress.eq('{MAC}')"]:
                return {"data":[], "totalCount":0}
            return {"data":[self.client], "totalCount":1}
        if path == "/" + CLIENT:
            return self.client
        self.assertEqual(path, "/" + CLIENT + "/actions")
        self.actions.append(body)
        if body["action"] == "AUTHORIZE_GUEST_ACCESS":
            self.client["access"].update(authorized=True, authorization={
                "authorizedAt":unifi.now().isoformat(),
                "expiresAt":(unifi.now()+dt.timedelta(minutes=body["timeLimitMinutes"])).isoformat()})
        else:
            self.client["access"]["authorized"] = False

    def test_verified_guest_and_restart_revoke(self):
        self.assertTrue(self.adapter.start(IP,TARGET).endswith(TOKEN))
        self.adapter.sync()
        self.assertEqual(self.actions,[dict(action="AUTHORIZE_GUEST_ACCESS", timeLimitMinutes=9)])
        self.assertTrue(self.grant["applied"])
        self.adapter.sync()
        self.assertEqual(len(self.actions),1)
        self.grants.clear()
        self.instance().sync()
        self.assertEqual(self.actions[-1], dict(action="UNAUTHORIZE_GUEST_ACCESS"))

    def test_requires_live_guest_address(self):
        for ip,target in [("192.0.2.8",TARGET),(IP,TARGET+"&id="+MAC),(IP,"/guest/s/other/?id="+MAC),
                          (IP,TARGET.replace(MAC,"02:00:00:00:00:99")),("198.51.100.7",TARGET)]:
            with self.assertRaises(ValueError):
                self.adapter.start(ip,target)
        self.client["access"]["type"]="STANDARD"
        with self.assertRaises(ValueError):
            self.adapter.start(IP,TARGET)
        self.adapter.api.assert_not_called()

    def test_rollback_failed_ack(self):
        def fail(path,*args):
            if path.startswith("/grants/"):
                raise OSError("no acknowledgement")
            return self.portal(path,*args)
        self.adapter.api.side_effect=fail
        with self.assertLogs(level="WARNING"):
            self.adapter.sync()
        self.assertFalse(self.grant["applied"])
        self.assertEqual(self.actions[-1]["action"], "UNAUTHORIZE_GUEST_ACCESS")

    def provisional(self):
        self.grant["access_until"] = self.grant["expires_at"]
        self.grant["expires_at"] = (unifi.now() + dt.timedelta(seconds=45)).isoformat()

    def test_provisional_minute_then_confirmed_limit(self):
        self.provisional()
        self.adapter.sync()
        self.assertEqual(self.actions, [dict(action="AUTHORIZE_GUEST_ACCESS", timeLimitMinutes=1)])
        self.assertTrue(self.grant["applied"])
        self.grant["expires_at"] = self.grant.pop("access_until")
        restarted = self.instance()
        restarted.sync()
        restarted.sync()
        self.assertEqual(len(self.actions), 2)
        self.assertEqual(self.actions[-1], dict(action="AUTHORIZE_GUEST_ACCESS", timeLimitMinutes=9))
        self.grants.clear()
        restarted.sync()
        self.assertEqual(self.actions[-1]["action"], "UNAUTHORIZE_GUEST_ACCESS")

    def test_provisional_never_adopts_new_authorization(self):
        self.provisional()
        self.adapter.sync()
        self.grant["expires_at"] = self.grant.pop("access_until")
        self.client["access"]["authorization"]["authorizedAt"] = (unifi.now()-dt.timedelta(minutes=1)).isoformat()
        self.adapter.sync()
        self.grants.clear()
        self.adapter.sync()
        self.assertEqual(len(self.actions), 1)

    def test_provisional_skips_insufficient_policy_time(self):
        self.provisional()
        self.grant["access_until"] = (unifi.now() + dt.timedelta(seconds=64)).isoformat()
        self.adapter.sync()
        self.assertFalse(self.actions)

    def test_provisional_rechecks_ownership_before_rollback(self):
        self.provisional()
        def replaced(path, *args):
            if path.startswith("/grants/"):
                self.client["access"]["authorization"]["authorizedAt"] = (unifi.now()-dt.timedelta(minutes=1)).isoformat()
                raise OSError("lost acknowledgement")
            return self.portal(path, *args)
        self.adapter.api.side_effect = replaced
        with self.assertLogs(level="WARNING"):
            self.adapter.sync()
        self.assertTrue(self.client["access"]["authorized"])
        self.assertEqual(len(self.actions), 1)

    def test_short_grant_and_other_access_untouched(self):
        original = self.grant["expires_at"]
        self.grant["expires_at"]=(unifi.now()+dt.timedelta(seconds=45)).isoformat()
        self.adapter.sync()
        self.assertFalse(self.actions)
        self.grant["expires_at"]=original
        self.adapter.sync()
        self.client["access"]["authorization"]["authorizedAt"]=unifi.now().isoformat()
        self.grants.clear()
        self.adapter.sync()
        self.assertEqual(len(self.actions),1)

    def test_connection_api_is_fixed_and_authenticated(self):
        net=unifi.Network(self.options)
        net.opener=Mock()
        response=Mock(status=200)
        response.read.return_value=json.dumps(self.client).encode()
        net.opener.open.return_value=unittest.mock.MagicMock()
        net.opener.open.return_value.__enter__.return_value=response
        net.details(CLIENT,MAC,IP)
        req=net.opener.open.call_args.args[0]
        self.assertEqual(req.full_url, self.options.api+"/v1/sites/"+SITE+"/clients/"+CLIENT)
        self.assertEqual(req.get_header("X-api-key"),"k"*48)
        self.assertIsNone(req.get_header("Authorization"))

if __name__=="__main__":
    unittest.main()
