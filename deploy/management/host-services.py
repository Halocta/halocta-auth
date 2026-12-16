#!/usr/bin/env python3
"""Apply the local management host's service settings. Run by its systemd timer."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

BASE = Path(__file__).resolve().parent
STATE = Path('/var/lib/halocta-site/node/node.json')
ENV = Path('/etc/halocta-site/node.env')
COMPOSE = ['docker', 'compose']
UNIT = 'halocta-site.service'


def run(args, data=None, timeout=120):
    return subprocess.run(args, input=data, cwd=BASE, check=True, capture_output=True,
                          text=True, timeout=timeout).stdout.strip()


def db(sql, **params):
    args = COMPOSE + ['exec', '-T', 'postgres', 'psql', '-XqAt', '-U', 'postgres', '-d', 'halocta', '-v', 'ON_ERROR_STOP=1']
    if (BASE/'deployment.json').is_file():
        args = [sys.executable, str(BASE/'first-run.py'), 'psql', '-XqAt', '-v', 'ON_ERROR_STOP=1']
    elif (BASE/'light.py').is_file():
        args = [sys.executable, str(BASE/'light.py'), 'runtime-psql', '-XqAt', '-v', 'ON_ERROR_STOP=1']
    for key, value in params.items():
        args.extend(['-v', key + '=' + str(value)])
    return run(args, sql)


def replace_file(path, body):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode='w') as tmp:
        tmp.write(body)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)


def verified_agent(state):
    # Prove this local agent belongs to this database using its enrolled identity.
    digest = hashlib.sha256(state['node_token'].encode()).hexdigest()
    return db("SELECT id FROM nodes WHERE id=:'node' AND token_hash=:'digest';",
              node=state['node_id'], digest=digest) == state['node_id']


class LocalInstallerRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def install_agent():
    api_env = json.loads(run(COMPOSE + ['config', '--format', 'json']))['services']['api']['environment']
    origin = api_env['HALOCTA_PUBLIC_URL'].rstrip('/')
    if not origin.startswith('https://'):
        raise ValueError('management HTTPS origin required')
    token = secrets.token_urlsafe(32)
    # Reserve the local agent once. A retry may renew a pending registration only.
    node = db(r"""BEGIN;
      SELECT singleton AS locked FROM management_host WHERE singleton FOR UPDATE \gset
      INSERT INTO nodes(id,site,services) SELECT :'candidate',m.site,h.protocols FROM management_host h
        CROSS JOIN management_node_placement m WHERE h.agent_node IS NULL AND m.site IS NOT NULL;
      UPDATE management_host SET agent_node=:'candidate' WHERE agent_node IS NULL AND EXISTS(SELECT FROM nodes WHERE id=:'candidate');
      UPDATE nodes n SET enroll_hash=:'digest',enroll_expires=now()+interval '15 minutes',services=h.protocols
        FROM management_host h WHERE n.id=h.agent_node AND n.token_hash='' AND NOT n.disabled RETURNING n.id;
      COMMIT;""", candidate='management-'+secrets.token_hex(6),digest=hashlib.sha256(token.encode()).hexdigest())
    if not node:
        raise ValueError('local enrollment unavailable')
    tls = ssl.create_default_context(cafile=str(BASE/'packages/management.crt'))
    opener = build_opener(ProxyHandler({}), LocalInstallerRedirects(), HTTPSHandler(context=tls))
    request = Request(origin+'/v1/node/installers/'+node, data=json.dumps({'enroll_token':token}).encode(),
                      headers={'Content-Type':'application/json'})
    with tempfile.NamedTemporaryFile() as installer, opener.open(request, timeout=90) as src:
        if src.headers.get_content_type()!="application/octet-stream":
            raise ValueError("unexpected installer response")
        shutil.copyfileobj(src, installer)
        installer.flush()
        subprocess.run(['bash',installer.name], capture_output=True, check=True, timeout=150)


def apply_protocols(h):
    state = json.loads(STATE.read_text()) if STATE.exists() else None
    if state and not verified_agent(state):
        raise ValueError('local agent identity mismatch')
    if state and not h['agent_node']:
        # Adoption keeps the services of an existing installation on first discovery.
        adopted=db("""UPDATE management_host h SET agent_node=n.id,protocols=CASE WHEN h.revision=0 THEN n.services ELSE h.protocols END
              FROM nodes n JOIN management_node_placement m ON m.site=n.site
              WHERE h.agent_node IS NULL AND n.id=:'node' RETURNING h.agent_node;""",node=state['node_id'])
        if adopted!=state['node_id']:
            raise ValueError('local agent belongs to another site')
        return
    if state and h['agent_node'] != state['node_id']:
        raise ValueError('local agent association mismatch')
    if h['revision']==h['applied']:
        if h['apply_error']:
            db("UPDATE management_host SET apply_error='' WHERE revision=:'rev';",rev=h['revision'])
        return
    desired = sorted(h['protocols'])
    if not state and desired:
        install_agent()
        state=json.loads(STATE.read_text())
    if state:
        if not verified_agent(state):
            raise ValueError('local agent registration mismatch')
        changed = sorted(state.get('services') or []) != desired
        if changed or h['apply_error'] or h['applied']!=h['revision']:
            # Stop before changing the agent's saved settings. Its bearer and queue stay in place.
            if changed or not desired:
                run(['systemctl','stop',UNIT])
            state['services']=desired
            replace_file(STATE,json.dumps(state))
            lines=[line for line in ENV.read_text().splitlines() if not line.startswith('HALOCTA_SERVICES=')]
            replace_file(ENV,'\n'.join([*lines,'HALOCTA_SERVICES='+(','.join(desired) or 'none')])+'\n')
            db("UPDATE nodes SET services=ARRAY(SELECT jsonb_array_elements_text(:'services'::jsonb)) WHERE id=:'node';",
               services=json.dumps(desired),node=state['node_id'])
            if desired:
                run(['systemctl','enable','--now',UNIT])
            else:
                run(['systemctl','disable',UNIT])
            members='halocta-site-members.timer'
            if Path('/etc/systemd/system/'+members).exists():
                run(['systemctl','enable' if 'radius' in desired else 'disable','--now',members])
    db("UPDATE management_host SET applied=:'rev',apply_error='' WHERE revision=:'rev';",rev=h['revision'])


def apply_sso():
    services=run(COMPOSE+['--profile','installation','config','--services']).splitlines()
    if not {'sso','sso-bootstrap','sso-web'}.issubset(services):
        return  # An independently deployed instance enforces its role through PostgreSQL.
    active=run(COMPOSE+['ps','--status','running','--services']).splitlines()
    enabled=db("SELECT coalesce((SELECT enabled FROM sso_node_roles WHERE target='management'),false);")=='t'
    if enabled and not {'sso','sso-web'}.issubset(active):
        run(COMPOSE+['run','--rm','--no-deps','--user','0','--entrypoint','sh','sso-bootstrap','-ec',
                     'mkdir -p /state/management && chown 65532:65532 /state/management && chmod 0700 /state/management'])
        run(COMPOSE+['run','--rm','--no-deps','sso-bootstrap'])
        run(COMPOSE+['up','-d','--wait','sso','sso-web'])
    elif not enabled and any(s in active for s in ('sso','sso-web')):
        run(COMPOSE+['stop','sso-web','sso'])


def main():
    host=json.loads(db("UPDATE management_host h SET worker_seen=now(),hostname=:'host' WHERE singleton RETURNING row_to_json(h);",
                       host=socket.gethostname()))
    try:
        apply_protocols(host)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        db("UPDATE management_host SET apply_error='local agent configuration failed' WHERE revision=:'rev';",rev=host['revision'])
        print('Unable to apply local protocol configuration. Check the installed agent identity, runtime and service journal.',flush=True)
    apply_sso()


if __name__=='__main__':
    if sys.argv[1:]==['--sso-only']:
        apply_sso()
    elif not sys.argv[1:]:
        main()
    else:
        raise SystemExit('usage: host-services.py [--sso-only]')
