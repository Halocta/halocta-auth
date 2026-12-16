"""Exercise the first-install transaction on a disposable socket-only PostgreSQL cluster."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock


HERE = Path(__file__).resolve().parent
GROUPS = "SELECT name,parent,description,tz FROM user_groups ORDER BY name"
INITIAL_GROUPS = """Contractor||外包及合作人员账号|
Employee||内部员工账号|
Guest||访客账号|
PortalApprover||可在门户中指定的员工审批组|"""


@unittest.skipIf(os.geteuid() == 0 or not shutil.which("pg_config"), "requires unprivileged PostgreSQL tools")
class FirstRunGroupsTest(unittest.TestCase):
    def setUp(self):
        bindir = Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())
        if not all((bindir/name).is_file() for name in ("initdb", "pg_ctl", "psql")):
            self.skipTest("requires local PostgreSQL server binaries")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        self.addCleanup(os.umask, os.umask(0o077))
        os.chdir(tmp.name)
        self.env = dict(PATH=str(bindir)+":/usr/bin:/bin", HOME=tmp.name, LC_ALL="C",
                        PGHOST=tmp.name, PGOPTIONS="-c client_min_messages=warning")
        self.psql = [str(bindir/"psql"), "-X", "-h", tmp.name, "-v", "ON_ERROR_STOP=1"]
        subprocess.run([bindir/"initdb", "-D", "data", "--auth-local=peer", "--auth-host=reject",
                        "--encoding=UTF8", "--locale=C", "--no-sync"], env=self.env, check=True,
                       stdout=subprocess.DEVNULL)
        with Path("data/postgresql.conf").open("a") as f:
            f.write("\nlisten_addresses=''\nunix_socket_permissions=0700\n"
                    "unix_socket_directories='" + tmp.name.replace("'", "''") + "'\n")
        control = [bindir/"pg_ctl", "-D", str(Path("data").resolve()), "-w", "-s"]
        subprocess.run([*control, "-l", "server.log", "start"], env=self.env, check=True)
        self.addCleanup(subprocess.run, [*control, "-m", "fast", "stop"], env=self.env, check=True)
        self.sql("CREATE DATABASE halocta", "postgres")

        for path in (HERE/"first-run.py", HERE/"first-run-guard.sql", HERE/"api-role.sql",
                     HERE/"api-role-verifier.py", HERE/"base/node-software.sql",
                     HERE.parent/"postgres/schema.sql", HERE.parent/"employee-portal/sso-node-grants.sql",
                     HERE.parent/"employee-portal/ad-directory.sql"):
            shutil.copy(path, path.name)
        # pg_read_file resolves a relative path inside this test cluster's data directory.
        Path("data/fixture-storage-key").write_text("a"*64)
        sql = (HERE/"protect-storage.sql").read_text()
        Path("protect-storage.sql").write_text(sql.replace("/run/secrets/halocta-storage-key", "fixture-storage-key"))
        Path(".env").write_text("HALOCTA_FIRST_RUN=pending\nHALOCTA_INSTALL_ID="+"1"*64+"\nAPI_DB_PASSWORD="+"2"*64+
                                "\nHALOCTA_URL_HOST=setup.example\nWEB_PORT=443\nSSO_PORT=9443\n")
        endpoint = dict(mode="external", host="db.example", user="fixture", password="test", ca="test")
        redis_ca = subprocess.check_output(["openssl", "req", "-new", "-x509", "-newkey", "ec",
                                            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                                            "-keyout", os.devnull, "-subj", "/CN=fixture"],
                                           text=True, stderr=subprocess.DEVNULL)
        Path("deployment.json").write_text(json.dumps(dict(
            site="global", description="Test", admin="admin", postgres=dict(endpoint, port=5432),
            redis=dict(endpoint, port=6379, ca=redis_ca), hash="$argon2id$v=19$m=65536,t=3,p=4$"+"a"*22+"$"+"a"*43)))
        self.first = runpy.run_path("first-run.py")

    def sql(self, statement, database="halocta"):
        return subprocess.check_output([*self.psql, "-d", database, "-qAtc", statement],
                                       env=self.env, text=True).strip()

    def provision(self, failure=None):
        def local_command(cfg, args):
            self.assertNotIn("$argon2id", " ".join(args))
            return [*self.psql, "-d", "halocta", "-o", os.devnull, *args], self.env

        def run_local(args, **kwargs):
            self.assertEqual(args[:len(self.psql)], self.psql)
            result = subprocess.run(args, stderr=subprocess.PIPE, **kwargs)
            if failure:
                self.assertIn(failure, result.stderr)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
            return result

        provision = self.first["provision"]
        commands = mock.Mock(run=run_local, check_output=subprocess.check_output)
        with mock.patch.dict(provision.__globals__, pg_command=local_command, topology=mock.Mock(), subprocess=commands):
            if failure:
                with self.assertRaisesRegex(SystemExit, "rolled back"):
                    provision()
            else:
                provision()

    def test_empty_groups_only_on_fresh_install(self):
        self.provision()
        self.assertEqual(self.sql(GROUPS), INITIAL_GROUPS)
        for table in ("users", "policies", "identity_sources", "site_portal_grants",
                      "endpoint_groups", "device_groups"):
            self.assertEqual(self.sql(f"SELECT count(*) FROM {table}"), "0", table)
        self.assertEqual(self.sql("SELECT count(*) FROM settings WHERE section='portal'"), "0")
        # A retry after commit may still have pending in .env.
        self.sql("UPDATE user_groups SET description='site managed' WHERE name='Guest'; "
                 "DELETE FROM user_groups WHERE name='PortalApprover'")
        before_retry = self.sql(GROUPS)
        self.provision()
        self.assertEqual(self.sql(GROUPS), before_retry)
        self.first["complete"]()
        self.sql("UPDATE user_groups SET name='Visitors' WHERE name='Guest'; "
                 "UPDATE user_groups SET parent='Employee',tz='Asia/Shanghai' WHERE name='Contractor'")
        before_upgrade = self.sql(GROUPS)
        self.provision()
        self.assertEqual(self.sql(GROUPS), before_upgrade)

    def test_first_admin_site_and_independent_origins(self):
        config = Path("deployment.json")
        cfg = dict(json.loads(config.read_text()),site="hq",description="总部",admin="first-admin",
                   employee_origin="https://SSO.auth.example:443/",guest_origin="https://portal.auth.example:8843")
        config.write_text(json.dumps(cfg))
        self.provision()
        self.assertEqual(self.sql("SELECT username, role, password_hash FROM admin_accounts"),
                         "first-admin|super_admin|"+cfg["hash"])
        self.assertEqual(self.sql("SELECT name, description FROM sites WHERE name=(SELECT site FROM deployment_global_site)"),"hq|总部")
        self.assertEqual(self.sql("SELECT issuer FROM sso_provider_settings"),"https://sso.auth.example/employee/oidc")
        self.assertEqual(self.sql("SELECT value->>'guest_origin' FROM settings WHERE section='system-domains'"),"https://portal.auth.example:8843")
        self.first["complete"]()
        self.assertNotIn("hash",json.loads(config.read_text()))
        self.assertEqual(config.stat().st_mode & 0o777,0o600)
        self.provision()
        self.assertEqual(self.sql("SELECT count(*) FROM admin_accounts"),"1")
        self.assertEqual(self.sql("SELECT count(*) FROM admin_audit WHERE action='deployment.initialize'"),"1")

    def test_upgrade_from_guest_only_does_not_add_groups(self):
        self.provision()
        self.first["complete"]()
        self.sql("DELETE FROM user_groups WHERE name<>'Guest'; UPDATE user_groups SET description=''")
        self.provision()
        self.assertEqual(self.sql(GROUPS), "Guest|||")

    def test_nonempty_database_remains_untouched(self):
        self.sql("CREATE TABLE user_groups(name text PRIMARY KEY, description text); "
                 "INSERT INTO user_groups VALUES ('Guest','existing')")
        self.provision(failure="First installation requires a dedicated empty database")
        self.assertEqual(self.sql("SELECT * FROM user_groups"), "Guest|existing")
        self.assertEqual(self.sql("SELECT to_regnamespace('halocta_private') IS NULL"), "t")

    def test_installation_failure_rolls_back_groups_and_marker(self):
        # Fail after inserting the groups, in the same transaction as the administrator.
        with Path("schema.sql").open("a") as schema:
            schema.write("\nALTER TABLE admin_accounts ADD CONSTRAINT fixture_block CHECK (false);\n")
        self.provision(failure="fixture_block")
        self.assertEqual(self.sql("SELECT to_regclass('public.user_groups') IS NULL"), "t")
        self.assertEqual(self.sql("SELECT to_regnamespace('halocta_private') IS NULL"), "t")
        shutil.copy(HERE.parent/"postgres/schema.sql", "schema.sql")
        self.provision()
        self.assertEqual(self.sql(GROUPS), INITIAL_GROUPS)


if __name__ == "__main__":
    unittest.main()
