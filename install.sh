#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"
log() { printf '[recon-attack-surface-discovery] %s\n' "$*"; }
fail() { printf '[recon-attack-surface-discovery] ERROR: %s\n' "$*" >&2; exit 1; }
source "$ROOT_DIR/scripts/runtime.sh"
if [[ ${1:-} == --check-only ]]; then
  CLI_PYTHON="$(select_recon_python)"
  exec "$CLI_PYTHON" services/tool_service/main.py --check-only
fi
[[ $# == 0 ]] || fail 'Usage: ./install.sh [--check-only]'
mkdir -p bin/runtime Results
case "$(uname -s)" in
 Linux)
  grep -Eqi 'debian|ubuntu' /etc/os-release || fail 'Use Debian/Ubuntu or Docker.'
  SUDO=(); if [[ $(id -u) != 0 ]]; then SUDO=(sudo); fi
  "${SUDO[@]}" apt-get update
  "${SUDO[@]}" apt-get install -y --no-install-recommends ca-certificates curl git golang-go build-essential libpcap-dev nmap python3 python3-venv tar unzip
  ;;
 Darwin)
  command -v brew >/dev/null || fail 'Install Homebrew from https://brew.sh first.'
  brew_missing git go nmap python@3.14 uv
  ;;
 *) fail 'Unsupported OS; use Docker.' ;;
esac
CLI_PYTHON="$(select_recon_python)"
ensure_uv
ensure_go
if [[ $(uname -s) == Darwin ]]; then
  export RECON_HARVESTER_PYTHON="$(select_homebrew_python)"
else
  uv python install --no-bin 3.14
  export RECON_HARVESTER_PYTHON="$(uv python find --managed-python 3.14)"
fi
log 'Preparing all tools and DNS wordlists...'
log "Recon CLI Python: $CLI_PYTHON"
log "theHarvester Python: $RECON_HARVESTER_PYTHON"
"$CLI_PYTHON" services/tool_service/main.py --all
log 'Checking the project launcher...'
"$ROOT_DIR/recon-attack-surface-discovery" --help >/dev/null
log 'Installation complete. Start with: ./recon-attack-surface-discovery'
