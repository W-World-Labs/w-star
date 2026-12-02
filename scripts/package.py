import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
release = ROOT / 'target/x86_64-unknown-linux-musl/release'
output = Path(sys.argv[1]).resolve()
output.mkdir()
for binary, name, budget in [('star', 'star-client', 6291456), ('star-agent', 'star-agent', 5242880), ('star-control', 'star-control', 7340032)]:
    destination = output / (name + '-linux-amd64')
    shutil.copy2(release / binary, destination)
    if binary == 'star':
        subprocess.run(['strip', '--strip-all', destination], check=True)
    else:
        subprocess.run(['python3', ROOT / 'scripts/retain-runtime-symbols.py', destination], check=True)
    destination.chmod(0o755)
    description = subprocess.check_output(['file', '-b', destination], text=True, timeout=15)
    headers = subprocess.check_output(['readelf', '-l', destination], text=True, timeout=15)
    dynamic = subprocess.check_output(['readelf', '-d', destination], text=True, timeout=15)
    if not re.search(r'static(?:ally linked|-pie linked)', description, re.I) or 'INTERP' in headers or '(NEEDED)' in dynamic:
        raise SystemExit('Formal linux-amd64 binary is not static: ' + name)
    if destination.stat().st_size > budget:
        raise SystemExit('Existing binary size budget exceeded: ' + name)
    print(name, destination.stat().st_size, description.strip())
(output / 'SHA256SUMS').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + p.name + '\n' for p in sorted(output.iterdir()) if p.name != 'SHA256SUMS'))
(output / 'SHA256SUMS').chmod(0o644)
subprocess.run(['python3', ROOT / 'scripts/accept-release.py', output], check=True, timeout=120)
