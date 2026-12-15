$ErrorActionPreference = 'Stop'
if (-not (Get-Command mise -ErrorAction SilentlyContinue)) {
  if (Get-Command winget -ErrorAction SilentlyContinue) {
    winget install --id jdx.mise -e --accept-package-agreements --accept-source-agreements
  } else { throw 'Install mise first: https://mise.jdx.dev/getting-started.html' }
}
if (-not (Get-Command mise -ErrorAction SilentlyContinue)) { throw 'Restart terminal to refresh PATH after installing mise' }
mise install
if ($LASTEXITCODE -ne 0) { throw 'mise install failed' }
mise exec -- cargo xtask doctor
