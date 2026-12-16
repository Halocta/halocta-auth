"""First-install controller. Only the transient unprivileged container accepts HTTP."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import quote, urlsplit

BASE = Path(__file__).resolve().parent
os.chdir(BASE)
os.umask(0o077)
ENV = Path(".env")
CONFIG = Path("deployment.json")
TOKEN = Path("setup.token")
CERT = Path("tls/server.crt")
CERT_MARK = Path("tls/.setup-certificate")
TLS_FILES = (Path("tls/ca.crt"), Path("tls/ca.key"), Path("tls/server.key"))
COMPOSE = ["docker", "compose"]
UNIT = "halocta-setup-" + hashlib.sha256(str(BASE).encode()).hexdigest()[:12]


def env_values():
    return dict(line.split("=", 1) for line in ENV.read_text().splitlines() if "=" in line and not line.startswith("#"))


def atomic(path, value, mode=0o600):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
        f.write(value)
        f.flush()
        os.fsync(f.fileno())
        os.fchmod(f.fileno(), mode)
    os.replace(f.name, path)


def save_env(values):
    lines = [s for s in ENV.read_text().splitlines() if s.split("=", 1)[0] not in values]
    atomic(ENV, "\n".join(lines + [k + "=" + v for k, v in values.items()]) + "\n")


def origin(raw, guest=False):
    """Validate at the host boundary before writing dotenv, SQL or OpenSSL input."""
    if not isinstance(raw, str) or not re.fullmatch(
            r"https://(?:\[[A-Fa-f0-9:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?/?", raw):
        raise ValueError("Invalid HTTPS origin")
    url = urlsplit(raw)
    host = url.hostname
    if url.port == 0:
        raise ValueError("Invalid HTTPS port")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        last = host.rsplit(".", 1)[-1]
        if (len(host) > 253 or last.isdigit() or last.startswith("0x")
                or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split("."))):
            raise ValueError("Invalid HTTPS hostname") from None
    else:
        if guest and (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local
                      or (ip.version == 4 and (ip.packed[0] == 0 or ip.packed[0] >= 224))
                      or (ip.version == 6 and ip.ipv4_mapped)):
            raise ValueError("Guest ingress must use a unicast address")
        host = str(ip) if ip.version == 4 else "[" + str(ip) + "]"
    value = "https://" + host + (f":{url.port}" if url.port not in (None, 443) else "")
    if guest and (len(value) > 160 or host == "localhost"):
        raise ValueError("Invalid guest origin")
    return value


def tls_fingerprint(leaf):
    return hashlib.sha256(b"".join(p.read_bytes() for p in (leaf, *TLS_FILES))).hexdigest()


def installer_certificate():
    paths = [CERT_MARK, CERT, *TLS_FILES]
    return (not CERT.parent.is_symlink() and all(p.is_file() and not p.is_symlink() for p in paths)
            and tls_fingerprint(CERT) in CERT_MARK.read_text().splitlines())


def domain_defaults(env):
    host = env["HALOCTA_URL_HOST"]
    return dict(management_origin=origin(f"https://{host}:{env['WEB_PORT']}"),
                employee_origin=origin(env.get("SSO_PUBLIC_ORIGIN") or f"https://{host}:{env['SSO_PORT']}"),
                employee_port=int(env["SSO_PORT"]),
                management_local=ipaddress.ip_address(env.get("WEB_BIND","127.0.0.1").strip("[]")).is_loopback,
                employee_local=ipaddress.ip_address(env.get("SSO_BIND","127.0.0.1").strip("[]")).is_loopback,
                employee_uses_management_host=not env.get("SSO_PUBLIC_ORIGIN"),
                management_editable=env.get("HALOCTA_FIRST_RUN") == "pending" and installer_certificate())


def validate_domains(cfg, env):
    defaults = domain_defaults(env)
    management = origin(cfg.get("management_origin") or defaults["management_origin"])
    endpoint = urlsplit(management)
    if (endpoint.port or 443) != int(env["WEB_PORT"]):
        raise ValueError("The setup page cannot change WEB_PORT")
    if not defaults["management_editable"] and management != defaults["management_origin"]:
        raise ValueError("Cannot change the management host of an existing certificate")
    host = f"[{endpoint.hostname}]" if ":" in endpoint.hostname else endpoint.hostname
    employee = origin(cfg.get("employee_origin") or env.get("SSO_PUBLIC_ORIGIN") or f"https://{host}:{env['SSO_PORT']}")
    guest = origin(cfg["guest_origin"], guest=True) if cfg.get("guest_origin") else ""
    if len({management, employee, guest}) != 3:
        raise ValueError("Service origins must be distinct")
    return management, employee


def extend_certificate(hosts):
    # The browser keeps polling the original URL until the production listener
    # takes over. Keep the original SANs, server key and trusted installation CA.
    names = ssl._ssl._test_decode_cert(str(CERT)).get("subjectAltName", ())
    hosts.update(name.lower() for kind, name in names if kind in ("DNS", "IP Address"))
    sans = set()
    for name in hosts:
        try:
            sans.add("IP:" + str(ipaddress.ip_address(name)))
        except ValueError:
            origin("https://" + name)
            sans.add("DNS:" + name)
    if len(sans) == len(names):
        return
    with tempfile.TemporaryDirectory(dir=CERT.parent) as stage:
        leaf = Path(stage)/"server.crt"
        ext = Path(stage)/"server.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                       "extendedKeyUsage=serverAuth\nsubjectAltName=" + ",".join(sorted(sans)) + "\n")
        csr = subprocess.check_output(["openssl", "req", "-new", "-key", "tls/server.key",
                                       "-subj", "/CN=Halocta Auth Management"])
        subprocess.run(["openssl", "x509", "-req", "-CA", "tls/ca.crt", "-CAkey", "tls/ca.key",
                        "-set_serial", "0x" + secrets.token_hex(16), "-days", "365", "-sha256",
                        "-extfile", str(ext), "-out", str(leaf)], input=csr, check=True)
        subprocess.run(["openssl", "verify", "-CAfile", "tls/ca.crt", "-purpose", "sslserver", str(leaf)],
                       stdout=subprocess.DEVNULL, check=True)
        # An interruption between the two atomic replacements must be retryable.
        atomic(CERT_MARK, CERT_MARK.read_text() + tls_fingerprint(leaf) + "\n")
        leaf.chmod(0o644)
        os.replace(leaf, CERT)


def apply_domains():
    env = env_values()
    if env.get("HALOCTA_FIRST_RUN") != "pending":
        return
    cfg = json.loads(CONFIG.read_text())
    management, employee = validate_config(cfg)
    host = urlsplit(management).hostname
    if installer_certificate():
        extend_certificate({host, urlsplit(employee).hostname})
    values = {"HALOCTA_PUBLIC_HOST": host, "HALOCTA_URL_HOST": f"[{host}]" if ":" in host else host}
    if cfg.get("employee_origin") or env.get("SSO_PUBLIC_ORIGIN"):
        values["SSO_PUBLIC_ORIGIN"] = employee
    save_env(values)


def manifest():
    # Expand the trusted package's YAML anchors while retaining Compose ${...}
    # expressions. Explicit -f excludes any previously generated topology.
    args = COMPOSE + ["--profile", "*", "-f", "compose.yaml", "config", "--no-interpolate",
                      "--no-normalize", "--no-path-resolution", "--format", "json"]
    return json.loads(subprocess.check_output(args))


def start():
    if not CONFIG.exists() and os.environ.get("SSO_PUBLIC_ORIGIN"):
        # systemd does not inherit the environment of install.sh.
        save_env({"SSO_PUBLIC_ORIGIN": origin(os.environ["SSO_PUBLIC_ORIGIN"])})
    if not TOKEN.exists():
        atomic(TOKEN, secrets.token_urlsafe(32) + "\n")
    if os.geteuid() == 0 and Path("/run/systemd/system").exists():
        if not re.fullmatch(r"/[A-Za-z0-9/_.-]+", str(BASE)):
            raise SystemExit("Use a deployment directory suitable for systemd.")
        unit = f"""[Unit]
Description=Halocta first installation
After=docker.service
Requires=docker.service
ConditionPathExists={BASE}/setup.token
[Service]
Type=simple
WorkingDirectory={BASE}
ExecStart=/usr/bin/python3 {BASE}/first-run.py serve
Restart=on-failure
RestartSec=5s
UMask=0077
[Install]
WantedBy=multi-user.target
"""
        atomic(Path("/etc/systemd/system", UNIT + ".service"), unit, 0o644)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", "--now", UNIT + ".service"], check=True)
    else:
        with open(".first-run.log", "a") as log:
            subprocess.Popen([sys.executable, __file__, "serve"], stdin=subprocess.DEVNULL,
                             stdout=log, stderr=log, start_new_session=True)


def wizard(retry):
    env = env_values()
    services = manifest()["services"]
    bootstrap = dict(cert=Path("tls/server.crt").read_text(), key=Path("tls/server.key").read_text(),
                     token=TOKEN.read_text().strip(), retry=retry,
                     redis_external_only="redis" not in services,
                     storageFingerprint=hashlib.sha256(Path("secrets/storage-key").read_bytes()).hexdigest(),
                     **domain_defaults(env))
    image = services["api"]["image"]
    name = UNIT + "-web"
    # A supervisor killed while docker run was attached can leave its child
    # running. Only recover this controller's own labelled transient container.
    label = subprocess.run(["docker", "inspect", "-f", '{{index .Config.Labels "halocta.setup"}}', name],
                           capture_output=True, text=True)
    if label.returncode == 0 and label.stdout.strip() == str(BASE):
        subprocess.run(["docker", "stop", "-t", "2", name], check=True, stdout=subprocess.DEVNULL)
    args = ["docker", "run", "--rm", "-i", "--name", name, "--label", "halocta.setup="+str(BASE),
            "--user", "65532:65532", "--read-only", "--cap-drop", "ALL", "--pids-limit", "128",
            "--security-opt", "no-new-privileges:true", "--log-driver", "none",
            "-p", env["WEB_BIND"]+":"+env["WEB_PORT"]+":8443",
            "-v", str(BASE/"packages/admin-api")+":/first-run:ro", "-v", str(BASE/"packages/ui")+":/ui:ro",
            "--entrypoint", "/first-run", image, "first-run"]
    reply = subprocess.run(args, input=json.dumps(bootstrap), stdout=subprocess.PIPE, text=True, check=True)
    return json.loads(reply.stdout)


def serve():
    with open(".first-run.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        retry = False
        while TOKEN.exists() and env_values().get("HALOCTA_FIRST_RUN") == "pending":
            if retry or not CONFIG.exists():
                cfg = wizard(retry)
                if not CONFIG.exists():
                    validate_config(cfg)
                    atomic(CONFIG, json.dumps(cfg, ensure_ascii=False) + "\n")
            result = subprocess.run(["bash", "install.sh", "--apply-first-run"])
            if result.returncode == 0:
                return
            print("Installation failed. Correct the deployment settings and retry from the setup page.", flush=True)
            retry = True


def check_redis_mode(cfg, services=None):
    # Only the original package manifest determines which modes are available.
    # The generated site override omits external services even on legacy kits.
    if cfg["redis"]["mode"] == "managed":
        if services is None:
            services = manifest()["services"]
        if "redis" not in services:
            raise ValueError("This package requires an external Redis service with TLS.")


def validate_config(cfg):
    # This is the host privilege boundary. Restrict every value crossing into
    # a Compose model, dotenv file or psql process independently of the UI.
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", cfg["site"]) or not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", cfg["admin"]):
        raise ValueError("Invalid site or administrator identifier")
    if not 1 <= len(cfg["description"].strip()) <= 80 or any(ord(c)<32 for c in cfg["description"]):
        raise ValueError("Invalid site name")
    env = env_values()
    if env.get("HALOCTA_FIRST_RUN") != "ready" and not re.fullmatch(r"\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}",cfg["hash"]):
        raise ValueError("Invalid administrator password verifier")
    check_redis_mode(cfg)
    for spec in (cfg["postgres"], cfg["redis"]):
        if spec["mode"]=="managed":
            continue
        if spec["mode"]!="external" or type(spec["port"]) is not int or not 1 <= spec["port"] <= 65535:
            raise ValueError("Invalid external connection")
        host = spec["host"]
        try:
            ipaddress.ip_address(host)
            if "%" in host:
                raise ValueError("Scoped IP is unsupported")
        except ValueError:
            if len(host)>253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",p) for p in host.split(".")):
                raise ValueError("Invalid endpoint hostname") from None
        for key, limit in (("user",128),("password",1024)):
            if not 0<len(spec[key])<=limit or any(c in spec[key] for c in ("\x00","\n","\r")):
                raise ValueError("Invalid endpoint credentials")
        if not 1<=len(spec["ca"])<=32768:
            raise ValueError("Invalid CA size")
    if cfg["redis"]["mode"] == "external":
        host = cfg["redis"]["host"].lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if host == "localhost" or host.endswith(".localhost"):
                raise ValueError("Use a Redis hostname reachable from the management container") from None
        else:
            address = getattr(address, "ipv4_mapped", None) or address
            if address.is_loopback or address.is_unspecified:
                raise ValueError("Use a Redis address reachable from the management container")
        # The API reads this file through a read-only bind mount. Reject
        # unrelated PEM data, especially a private key pasted with the CA.
        ca = cfg["redis"]["ca"]
        if not re.fullmatch(r"\s*(?:-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*)+", ca, re.ASCII):
            raise ValueError("Redis CA must contain public PEM certificates only.")
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ca)
        except (ValueError, ssl.SSLError):
            raise ValueError("Invalid Redis CA certificate.") from None
    if env.get("HALOCTA_FIRST_RUN") == "pending":
        return validate_domains(cfg, env)


def endpoint_uri(pg, scheme):
    host = "[" + pg["host"] + "]" if ":" in pg["host"] else pg["host"]
    return f"{scheme}://{quote(pg['user'],safe='')}:{quote(pg['password'],safe='')}@{host}:{int(pg['port'])}"


def topology(cfg):
    model = manifest()
    services = model["services"]
    check_redis_mode(cfg, services)
    api = services["api"]
    api["environment"].pop("HALOCTA_ADMIN", None)
    values = {"COMPOSE_FILE": "compose.site.json" + (":compose.override.yaml" if Path("compose.override.yaml").exists() else "")}
    for name in ("postgres", "redis"):
        spec = cfg[name]
        if spec["mode"] == "managed":
            continue
        if spec["mode"] != "external":
            raise ValueError("Invalid dependency mode")
        if name == "redis":
            services.pop("redis", None)
            model.get("volumes", {}).pop("redis-data", None)
        else:
            del services["postgres"]
            del model["volumes"]["database"]
        for service in services.values():
            service.get("depends_on", {}).pop(name, None)
        cert = name + "-ca.crt"
        atomic(Path("secrets")/cert, spec["ca"], 0o444)
        mount = "./secrets/"+cert+":/etc/halocta/"+cert+":ro"
        if name == "postgres":
            # Percent encoding also prevents Compose interpolation in credentials.
            values["HALOCTA_BOOTSTRAP_DSN"] = endpoint_uri(spec, "postgres")+"/halocta?sslmode=verify-full&sslrootcert=/etc/halocta/postgres-ca.crt"
            for component in ("api", "sso", "sso-bootstrap"):
                if component in services:
                    service = services[component]
                    service["volumes"].append(mount)
                    service["environment"].update(PGHOST=spec["host"], PGPORT=str(spec["port"]), PGDATABASE="halocta",
                                                  PGSSLMODE="verify-full", PGTARGETSESSIONATTRS="read-write", PGSSLROOTCERT="/etc/halocta/postgres-ca.crt")
            api["environment"].update(HALOCTA_PG_DSN="user=halocta_management", PGPASSWORD="${API_DB_PASSWORD:?}")
            if "sso-bootstrap" in services:
                services["sso-bootstrap"]["environment"]["HALOCTA_BOOTSTRAP_PG_DSN"] = "${HALOCTA_BOOTSTRAP_DSN:?}"
        else:
            values["HALOCTA_REDIS_URL"] = endpoint_uri(spec, "rediss")
            api["environment"].pop("HALOCTA_REDIS_ADDR", None)
            api["environment"].update(HALOCTA_REDIS_URL="${HALOCTA_REDIS_URL:?}", HALOCTA_REDIS_CA="/etc/halocta/redis-ca.crt")
            api["volumes"].append(mount)
    if "postgres" in services:
        # The first schema, operator and site must commit together.
        services["postgres"]["volumes"] = [v for v in services["postgres"]["volumes"] if not v["target"].startswith("/docker-entrypoint-initdb.d/")]
    if "redis" in services:
        password = env_values().get("REDIS_PASSWORD") or secrets.token_hex(32)
        if not re.fullmatch("[a-f0-9]{64}", password):
            raise ValueError("Restore the managed Redis password")
        values["REDIS_PASSWORD"] = password
        atomic(Path("secrets/redis.conf"), "requirepass "+password+"\n", 0o444)
        services["redis"]["command"] = ["redis-server", "/etc/halocta-redis.conf"]
        services["redis"]["volumes"].append("./secrets/redis.conf:/etc/halocta-redis.conf:ro")
        api["environment"]["HALOCTA_REDIS_PASSWORD"] = "${REDIS_PASSWORD:?}"
    atomic(Path("compose.site.json"), json.dumps(model, indent=2)+"\n")
    save_env(values)


def pg_command(cfg, args, runtime=False):
    spec = cfg["postgres"]
    if spec["mode"] == "managed":
        return COMPOSE + ["exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "halocta", *args], os.environ
    env = {k:v for k,v in os.environ.items() if not k.startswith("PG")}
    env.update(PGHOST=spec["host"], PGPORT=str(spec["port"]), PGUSER=spec["user"], PGPASSWORD=spec["password"],
               PGDATABASE="halocta", PGSSLMODE="verify-full", PGCONNECT_TIMEOUT="10", PGTARGETSESSIONATTRS="read-write")
    if runtime:
        env.update(PGUSER="halocta_management", PGPASSWORD=env_values()["API_DB_PASSWORD"])
    cert = BASE/"secrets/postgres-ca.crt"
    if shutil.which("psql"):
        env["PGSSLROOTCERT"] = str(cert)
        return ["psql", *args], env
    env["PGSSLROOTCERT"] = "/pg-ca.crt"
    if Path("light-lock.json").exists():
        image = json.loads(Path("light-lock.json").read_text())["managed_images"]["postgres"]["tag"]
    else:
        image = manifest()["services"]["postgres"]["image"]
    command = ["docker", "run", "--rm", "-i", "--read-only", "--cap-drop", "ALL", "-v", str(cert)+":/pg-ca.crt:ro"]
    for key in env:
        if key.startswith("PG"):
            command.extend(["-e", key])
    return command+["--entrypoint", "psql", image, *args], env


def provision():
    cfg = json.loads(CONFIG.read_text())
    validate_config(cfg)
    topology(cfg)
    managed = [s for s in ("postgres", "redis") if cfg[s]["mode"] == "managed"]
    if Path("light.py").exists() and (managed or not shutil.which("psql")):
        # The verified dependency archive supplies both optional images, even
        # when only the command-line PostgreSQL client will use one of them.
        subprocess.run([sys.executable, "light.py", "images"], check=True)
    if managed:
        subprocess.run(COMPOSE+["up", "-d", "--wait", *managed], check=True)
    verifier = subprocess.check_output([sys.executable, "api-role-verifier.py"], text=True)
    sql = Path("first-run-guard.sql").read_text() + "\n"
    for file in ("schema.sql", "node-software.sql", "sso-node-grants.sql"):
        sql += Path(file).read_text()+"\n"
    sql += verifier + "\n" + Path("api-role.sql").read_text()+"\n"+Path("protect-storage.sql").read_text()+"\n"
    sql += r"""SELECT to_regclass('public.employee_portal_ad_directory') IS NOT NULL AS has_directory \gset
\if :has_directory
""" + Path("ad-directory.sql").read_text() + r"""
\endif
\if :fresh
SET LOCAL search_path = pg_catalog, public;
UPDATE public.sites SET name=:'site', description=:'description' WHERE name=(SELECT site FROM deployment_global_site);
-- These ordinary local groups start empty. Only the installer creates them.
INSERT INTO public.user_groups(name, description) VALUES
  ('Guest', '访客账号'),
  ('Employee', '内部员工账号'),
  ('Contractor', '外包及合作人员账号'),
  ('PortalApprover', '可在门户中指定的员工审批组');
INSERT INTO public.admin_accounts(username,password_hash,role) VALUES (:'admin', :'hash','super_admin');
INSERT INTO public.sso_provider_settings(issuer)
  SELECT :'employee_origin' || '/employee/oidc' WHERE :'employee_origin' <> '';
INSERT INTO public.settings(section, value)
  SELECT 'system-domains', jsonb_build_object('guest_origin', :'guest_origin'::text) WHERE :'guest_origin' <> '';
INSERT INTO public.admin_audit(username,action,detail) VALUES (:'admin','deployment.initialize',jsonb_build_object('site',:'site'::text));
\endif
"""
    settings = env_values()
    args = ["-Xq", "-v", "ON_ERROR_STOP=1", "-1", "-f", "-", "-v", "install_id="+settings["HALOCTA_INSTALL_ID"]]
    args.extend(["-v", "install_state="+settings["HALOCTA_FIRST_RUN"]])
    # Keep the bootstrap password verifier out of psql and Docker process listings.
    # Only the strictly validated Argon2 string may reach this psql metacommand.
    password_hash = cfg["hash"] if settings["HALOCTA_FIRST_RUN"] == "pending" else ""
    sql = "\\set hash '" + password_hash + "'\n" + sql
    for key in ("site", "description", "admin"):
        args.extend(["-v", key+"="+cfg[key]])
    for key in ("employee_origin", "guest_origin"):
        value = cfg.get(key) if settings["HALOCTA_FIRST_RUN"] == "pending" else ""
        normalized = origin(value, guest=key == "guest_origin") if value else ""
        args.extend(["-v", key + "=" + normalized])
    command, env = pg_command(cfg, args)
    if subprocess.run(command, input=sql, text=True, env=env).returncode:
        raise SystemExit("PostgreSQL rolled back the installation transaction.")


def complete():
    save_env({"HALOCTA_FIRST_RUN":"ready"})
    cfg = json.loads(CONFIG.read_text())
    if "hash" in cfg:
        del cfg["hash"]
        atomic(CONFIG, json.dumps(cfg, ensure_ascii=False)+"\n")
    TOKEN.unlink(missing_ok=True)
    CERT_MARK.unlink(missing_ok=True)


if __name__ == "__main__":
    op, *args = sys.argv[1:]
    if op == "psql":
        command, env = pg_command(json.loads(CONFIG.read_text()), args, runtime=True)
        os.execvpe(command[0], command, env)
    {"start":start, "serve":serve, "apply-domains":apply_domains, "provision":provision, "complete":complete}[op]()
