"""Star's release updater. Run from the systemd oneshot, independently of the two daemons."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path('/opt/w/apps/star')
CURRENT = ROOT / 'current'
PENDING = ROOT / '.update-previous'
REPO = 'W-World-Labs/w-star'
ASSETS = {'star-control': 'star-control', 'star-agent': 'star-agent', 'star': 'star-client'}
HEALTH = {'star-control': 8801, 'star-agent': 8802}
STABLE = r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'


def request(url):
    return urllib.request.urlopen(url, timeout=30)


def version(value):
    if not re.fullmatch(STABLE, value):
        raise ValueError('expected stable semantic version')
    return tuple(map(int, value.split('.')))


def health(service):
    with request(f'http://127.0.0.1:{HEALTH[service]}/v1/health') as response:
        data = json.load(response)
    if data['service'] != service or data['status'] != 'ok':
        raise RuntimeError(f'{service} unavailable')
    return data


def point(link, target):
    tmp = link.with_suffix('.next')
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(target)
    os.replace(tmp, link)


def restart():
    subprocess.run(['systemctl', 'restart', 'star-control.service', 'star-agent.service'],
                   check=True, timeout=90)


def ready(expected):
    for _ in range(45):
        try:
            control, agent = health('star-control'), health('star-agent')
            if control['version'] == agent['version'] == expected and control['agents'] > 0:
                return
        except (OSError, ValueError, KeyError, RuntimeError):
            pass
        time.sleep(2)
    raise RuntimeError('release did not reach healthy registered state')


def restore():
    previous = PENDING.resolve(strict=True)
    previous_version = (ROOT / '.update-version').read_text().strip()
    point(CURRENT, previous)
    restart()
    ready(previous_version)
    PENDING.unlink()
    print('Restored', previous_version, flush=True)


def run():
    if PENDING.is_symlink():
        restore()
    with request(f'https://api.github.com/repos/{REPO}/releases/latest') as response:
        release = json.load(response)
    tag = release['tag_name']
    if release['draft'] or release['prerelease'] or not tag.startswith('v'):
        raise ValueError('expected a stable GitHub Release')
    target = tag[1:]
    current = health('star-control')['version']
    if version(target) <= version(current):
        return
    if health('star-agent')['version'] != current:
        raise RuntimeError('installed versions differ')
    assets = {x['name']: x for x in release['assets']}
    base = f'https://github.com/{REPO}/releases/download/{tag}/'

    def download(name, limit):
        asset = assets[name]
        if asset['browser_download_url'] != base + name or not 0 < asset['size'] <= limit:
            raise ValueError('unexpected asset origin or size')
        with request(base + name) as response:
            data = response.read(limit + 1)
        if len(data) != asset['size']:
            raise ValueError('incomplete download')
        return data

    sums = {}
    for line in download('SHA256SUMS', 8192).decode('ascii').splitlines():
        digest, name = line.split()
        if not re.fullmatch('[0-9a-f]{64}', digest) or name in sums:
            raise ValueError('invalid SHA256SUMS')
        sums[name] = digest
    folder = Path(tempfile.mkdtemp(prefix=tag + '-', dir=ROOT / 'releases'))
    try:
        for binary, asset in ASSETS.items():
            name = asset + '-linux-amd64'
            data = download(name, 64 << 20)
            if hashlib.sha256(data).hexdigest() != sums[name]:
                raise ValueError('checksum mismatch for ' + name)
            path = folder / binary
            path.write_bytes(data)
            path.chmod(0o755)
        folder.chmod(0o755)
        (ROOT / '.update-version').write_text(current)
        point(PENDING, CURRENT.resolve(strict=True))
        point(CURRENT, folder)
        restart()
        ready(target)
        PENDING.unlink()
        print('Activated', tag, flush=True)
    except BaseException:
        if PENDING.is_symlink():
            restore()
        if CURRENT.resolve() != folder:
            shutil.rmtree(folder)
        raise


if __name__ == '__main__':
    with (ROOT / '.update-lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit(0)
        run()
