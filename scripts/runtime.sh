#!/usr/bin/env bash
# Sourced by install.sh. All project-managed runtimes stay under bin/.
export PATH="$ROOT_DIR/bin/runtime/go/bin:$ROOT_DIR/bin/runtime/uv/bin:$ROOT_DIR/bin/runtime/ruby/bin:$ROOT_DIR/bin/runtime/node/bin:$PATH"
export UV_PYTHON_INSTALL_DIR="$ROOT_DIR/bin/runtime/python"
export UV_CACHE_DIR="$ROOT_DIR/bin/runtime/uv-cache"
export GOTOOLCHAIN=auto
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1
brew_missing() {
  local formula
  for formula in "$@"; do
    if brew list --versions "$formula" >/dev/null 2>&1; then log "Already installed: $formula"; else brew install "$formula"; fi
  done
}
ensure_uv() {
  if command -v uv >/dev/null 2>&1; then return; fi
  python3 -m venv "$ROOT_DIR/bin/runtime/uv"
  "$ROOT_DIR/bin/runtime/uv/bin/python" -m pip install uv
}
ensure_go() {
  if go version | grep -Eq 'go1\.(2[1-9]|[3-9][0-9])(\.|[[:space:]])'; then return; fi
  "$ROOT_DIR/scripts/install-go.sh"
  hash -r
  go version
}

# Use the formula prefix rather than hard-coding Apple Silicon or Intel paths.
select_homebrew_python() {
  local prefix candidate
  command -v brew >/dev/null 2>&1 || return 1
  prefix="$(brew --prefix python@3.14 2>/dev/null)" || return 1
  [[ -n "$prefix" ]] || return 1
  candidate="$prefix/bin/python3.14"
  [[ -x "$candidate" ]] || return 1
  "$candidate" -I -S -c 'import sys; sys.exit(sys.version_info[:2] != (3, 14))' >/dev/null 2>&1 || return 1
  printf '%s\n' "$candidate"
}

# Prefer Homebrew on macOS; host Python remains sufficient for CLI-only diagnostics.
select_recon_python() {
  local candidate
  if [[ $(uname -s) == Darwin ]] && select_homebrew_python; then
    return 0
  fi
  candidate="$(command -v python3 || true)"
  if [[ -n "$candidate" ]] && "$candidate" -I -S -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
    printf '%s\n' "$candidate"
    return 0
  fi
  printf '%s\n' 'Recon CLI requires an installed host Python >= 3.10.' >&2
  return 1
}
