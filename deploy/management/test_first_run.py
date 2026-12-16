"""Exercise the first-install scripts with local TLS and no Docker or host changes."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


HERE = Path(__file__).resolve().parent


class FirstRunTests(unittest.TestCase):
    def setUp(self):
        stage = tempfile.TemporaryDirectory()
        self.addCleanup(stage.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        self.addCleanup(os.umask, os.umask(0o077))
        os.chdir(stage.name)
        for name in ("install.sh", "configure-host.py", "first-run.py"):
            shutil.copy(HERE/name, name)
        self.first = runpy.run_path("first-run.py")
        self.env = dict(PATH=stage.name + ":" + os.environ["PATH"], HALOCTA_PUBLIC_HOST="old.test",
                        WEB_PORT="8443", SSO_PORT="9443", HALOCTA_HOST_SERVICES="manual")
        # Stop right before host services or a database could be started.
        for name, body in {
            "docker": 'test "$1" != volume',
            "curl": "exit 0",
            "python3": f"""case "$*" in
                "first-run.py start") exit 0 ;;
                "first-run.py provision") exit 88 ;;
            esac
            exec "{sys.executable}" "$@"
            """,
        }.items():
            Path(name).write_text("#!/bin/sh\n" + body + "\n")
            Path(name).chmod(0o700)
        Path("SHA256SUMS").write_bytes(subprocess.check_output(["sha256sum", "install.sh"]))
        subprocess.run(["bash", "install.sh"], env=self.env, check=True, stdout=subprocess.DEVNULL)
        self.cfg = dict(site="global", description="Test", admin="admin", postgres={"mode":"managed"},
                        redis={"mode":"managed"}, hash="$argon2id$v=19$m=65536,t=3,p=4$"+"a"*22+"$"+"a"*43)

    def test_tls_and_retry(self):
        defaults = self.first["domain_defaults"](self.first["env_values"]())
        self.assertEqual(defaults, dict(management_origin="https://old.test:8443",
                         employee_origin="https://old.test:9443", management_editable=True,
                         employee_port=9443, management_local=True, employee_local=True,
                         employee_uses_management_host=True))
        self.cfg.update(management_origin="https://console.test:8443", employee_origin="https://staff.test",
                        guest_origin="https://guest.test")
        Path("deployment.json").write_text(json.dumps(self.cfg))
        self.env.update(SSO_PUBLIC_ORIGIN="https://old.test:9443", HALOCTA_URL_HOST="old.test")
        keys = (Path("tls/ca.crt"), Path("tls/ca.key"), Path("tls/server.key"))
        original = [p.read_bytes() for p in keys]
        for attempt in range(2):
            run = subprocess.run(["bash", "install.sh", "--apply-first-run"], env=self.env)
            self.assertEqual(run.returncode, 88)
            self.assertEqual(original, [p.read_bytes() for p in keys])
            env = self.first["env_values"]()
            self.assertEqual(env["HALOCTA_PUBLIC_HOST"], "console.test")
            self.assertEqual(env["HALOCTA_URL_HOST"], "console.test")
            self.assertEqual(env["SSO_PUBLIC_ORIGIN"], "https://staff.test")
            if attempt == 0:
                leaf = Path("tls/server.crt").read_bytes()
            else:
                self.assertEqual(leaf, Path("tls/server.crt").read_bytes())
        for host in ("old.test", "console.test", "staff.test"):
            subprocess.run(["openssl","verify","-CAfile","tls/ca.crt","-verify_hostname",host,
                            "tls/server.crt"], check=True, stdout=subprocess.DEVNULL)
        self.first["complete"]()
        self.assertFalse(Path("tls/.setup-certificate").exists())
        self.first["save_env"]({"SSO_PUBLIC_ORIGIN":"https://updated.test"})
        self.first["apply_domains"]()
        self.assertEqual(self.first["env_values"]()["SSO_PUBLIC_ORIGIN"], "https://updated.test")

    def test_custom_certificate_and_validation(self):
        env = self.first["env_values"]()
        self.first["CERT_MARK"].unlink()
        self.assertFalse(self.first["domain_defaults"](env)["management_editable"])
        leaf = Path("tls/server.crt").read_bytes()
        self.cfg.update(employee_origin="https://sso.test")
        Path("deployment.json").write_text(json.dumps(self.cfg))
        self.first["apply_domains"]()
        self.assertEqual(Path("tls/server.crt").read_bytes(), leaf)
        for changes in (dict(management_origin="https://new.test:8443"), dict(guest_origin="https://localhost"),
                        dict(guest_origin="https://sso.test:443"), dict(employee_origin="https://old.test:8443"),
                        dict(guest_origin="https://[::1]"), dict(employee_origin="https://bad.test\nX=Y"),
                        dict(guest_origin="https://foo.test/path"), dict(management_origin="https://old.test:8000")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.first["validate_config"](self.cfg | changes)

    def test_fixed_employee_origin(self):
        with mock.patch.dict(os.environ, SSO_PUBLIC_ORIGIN="https://Staff.test:443"), \
                mock.patch("os.geteuid", return_value=1000), mock.patch("subprocess.Popen"):
            self.first["start"]()
        env = self.first["env_values"]()
        defaults = self.first["domain_defaults"](env)
        self.assertEqual(defaults["employee_origin"], "https://staff.test")
        self.assertFalse(defaults["employee_uses_management_host"])
        with self.assertRaises(ValueError):
            self.first["validate_domains"]({"guest_origin":"https://staff.test"}, env)

    def test_listener_conflicts_and_status(self):
        before = Path(".env").read_bytes()
        for address, other in [("0.0.0.0","127.0.0.1"),("::","::1"),("127.0.0.1","127.0.0.1")]:
            with self.subTest(web=address,sso=other):
                run = subprocess.run([sys.executable,"configure-host.py"],capture_output=True,
                                     env=dict(self.env, WEB_BIND=address, SSO_BIND=other, SSO_PORT="08443"))
                self.assertNotEqual(run.returncode,0)
                self.assertIn(b"overlap",run.stderr)
                self.assertEqual(Path(".env").read_bytes(),before)
        subprocess.run([sys.executable,"configure-host.py"],check=True,capture_output=True,
                       env=dict(self.env,WEB_BIND="192.0.2.10",SSO_BIND="127.0.0.1",SSO_PORT="8443"))
        defaults=self.first["domain_defaults"](self.first["env_values"]())
        self.assertEqual(defaults["employee_port"],8443)
        self.assertTrue(defaults["employee_local"])
        self.assertFalse(defaults["management_local"])


if __name__ == "__main__":
    unittest.main()
