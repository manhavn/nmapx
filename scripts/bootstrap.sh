#!/usr/bin/env sh
set -eu
if ! command -v mise >/dev/null 2>&1; then
  echo 'mise missing: attempting official installer (requires network access).'
  if ! command -v curl >/dev/null 2>&1; then echo 'Install curl or mise first.' >&2; exit 1; fi
  curl -fsSL https://mise.run | sh
  export PATH="$HOME/.local/bin:$PATH"
fi
command -v mise >/dev/null 2>&1 || { echo 'mise installation failed' >&2; exit 1; }
mise install
mise exec -- cargo xtask doctor
printf '\nRun: mise exec -- cargo xtask build all\n'
