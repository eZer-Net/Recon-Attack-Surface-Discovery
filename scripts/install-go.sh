#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$(uname -m)" in x86_64|amd64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo 'Unsupported Go architecture' >&2; exit 1;; esac
case "$(uname -s)" in Linux) os=linux;; Darwin) os=darwin;; *) exit 1;; esac
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL 'https://go.dev/dl/?mode=json' -o "$tmp/releases.json"
read -r file digest < <(python3 - "$tmp/releases.json" "$os" "$arch" <<'EOF'
import json, sys
for release in json.load(open(sys.argv[1])):
    if release['stable']:
        for f in release['files']:
            if f['os']==sys.argv[2] and f['arch']==sys.argv[3] and f['kind']=='archive':
                print(f['filename'], f['sha256']); sys.exit(0)
sys.exit('No stable Go release for platform')
EOF
)
curl -fsSL "https://go.dev/dl/$file" -o "$tmp/$file"
python3 - "$tmp/$file" "$digest" <<'EOF'
import hashlib, sys
with open(sys.argv[1], 'rb') as f:
    h=hashlib.sha256()
    for chunk in iter(lambda: f.read(1024*1024), b''): h.update(chunk)
    if h.hexdigest()!=sys.argv[2]: sys.exit('Go checksum mismatch')
EOF
tar -xzf "$tmp/$file" -C "$tmp"
mkdir -p "$ROOT_DIR/bin/runtime"
rm -rf "$ROOT_DIR/bin/runtime/go"
mv "$tmp/go" "$ROOT_DIR/bin/runtime/go"
