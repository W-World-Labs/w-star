#!/usr/bin/env python3
"""Accept the packaged binaries over loopback, with a disposable synthetic DB."""
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

PACKAGE = Path(sys.argv[1]).resolve()
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def get(url, host=None):
    request = urllib.request.Request(url, headers={'Host': host} if host else {})
    with OPENER.open(request, timeout=2) as response:
        return response.read()


def wait(probe, processes):
    deadline = time.monotonic() + 25
    while True:
        if any(process.poll() is not None for process in processes):
            raise SystemExit('Packaged service exited before acceptance')
        try:
            result = probe()
            if result:
                return result
        except (OSError, ValueError):
            pass
        if time.monotonic() >= deadline:
            raise SystemExit('Packaged service acceptance timed out')
        time.sleep(0.1)


with tempfile.TemporaryDirectory(prefix='star-accept-') as directory, contextlib.ExitStack() as stack:
    home = Path(directory)
    control_port, agent_port, origin_port = port(), port(), port()
    control_url = f'http://127.0.0.1:{control_port}'
    agent_url = f'http://127.0.0.1:{agent_port}'
    enrollment, tunnel = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    env = {'PATH': os.environ['PATH'], 'HOME': directory, 'W_SELF_UPDATE_DISABLE': '1',
           'W_RADAR_ENABLED': 'false', 'RUST_LOG': 'warn'}
    processes = []

    def start(name, config, arguments=()):
        log = stack.enter_context(tempfile.TemporaryFile())
        process = subprocess.Popen([str(PACKAGE / (name + '-linux-amd64')), *arguments],
                                   cwd=directory, env={**env, **config}, stdout=log, stderr=log)
        processes.append(process)

    def cleanup():
        for process in reversed(processes):
            process.terminate()
        for process in reversed(processes):
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    stack.callback(cleanup)
    database = home / 'synthetic.db'
    start('star-control', {'STAR_LISTEN': f'127.0.0.1:{control_port}', 'STAR_DATABASE_URL': f'sqlite://{database}?mode=rwc',
                          'STAR_PUBLIC_URL': control_url, 'STAR_JWT_SECRET': secrets.token_urlsafe(48)})
    wait(lambda: get(control_url + '/v1/health'), processes)
    if get(control_url + '/') != (Path(__file__).resolve().parents[1] / 'star-control/web/dist/index.html').read_bytes():
        raise SystemExit('Packaged control did not embed the exact built frontend')
    json.loads(get(control_url + '/openapi.json'))
    for route in ['/v1/auth/me', '/v1/tunnels', '/v1/admin/moderation']:
        try:
            get(control_url + route)
            raise SystemExit('Anonymous access accepted on ' + route)
        except urllib.error.HTTPError as error:
            if error.code != 401:
                raise
    with sqlite3.connect(database) as db:
        db.execute("INSERT INTO users (id,wid_sub,name,is_super_admin,created_at) VALUES (1,'ci-owner','Synthetic',1,0)")
        db.execute("INSERT INTO agents (id,name,region,l2_domain,status,enrollment_token_hash,created_at) VALUES ('agent1','Synthetic','local','agent.invalid','offline',?,0)", (hashlib.sha256(enrollment.encode()).hexdigest(),))
        db.execute("INSERT INTO tunnels (owner_user_id,node_id,subdomain,public_url,protocol,created_at,auth_token) VALUES (1,'agent1','ci','https://ci.agent.invalid','http',0,?)", (tunnel,))
    start('star-agent', {'STAR_AGENT_LISTEN': f'127.0.0.1:{agent_port}', 'STAR_CONTROL_URL': control_url,
                         'STAR_AGENT_ENROLLMENT_TOKEN': enrollment, 'STAR_AGENT_ID': 'agent1',
                         'STAR_AGENT_REGION': 'local', 'STAR_AGENT_DOMAIN': 'agent.invalid', 'STAR_AGENT_HEARTBEAT_SECS': '1'})
    wait(lambda: b'agent1' in get(control_url + '/v1/regions'), processes)
    marker = b'STAR-CI-LOOPBACK-ONLY'

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(marker)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', origin_port), Origin)
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    start('star-client', {'STAR_SERVER_URL': f'ws://127.0.0.1:{agent_port}', 'STAR_TOKEN': tunnel},
          ['http', str(origin_port), '--subdomain', 'ci'])
    wait(lambda: get(agent_url + '/', 'ci.agent.invalid') == marker, processes)
    print('Accepted packaged control + agent + client: embedded SPA, OpenAPI, anonymous401, enrollment, control-verified token and real HTTP forwarding. No production data or listeners.')
