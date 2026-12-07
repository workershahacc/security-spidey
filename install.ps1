# Links the /security-spidey skill into Claude Code. -WithTools also installs the scanners.
param([switch]$WithTools)
$ErrorActionPreference = 'Stop'

$source = Join-Path $PSScriptRoot 'skills\security-spidey'
$skills = Join-Path $env:USERPROFILE '.claude\skills'
$link = Join-Path $skills 'security-spidey'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Node.js 20 or newer is required: https://nodejs.org' }

if ($WithTools) {
    winget install --id AquaSecurity.Trivy -e --accept-source-agreements
    winget install --id EclipseAdoptium.Temurin.21.JRE -e --accept-source-agreements
    winget install --id ZAP.ZAP -e --accept-source-agreements
    # Semgrep gets its own virtual environment so it cannot disturb other Python projects.
    $venv = Join-Path $env:LOCALAPPDATA 'security-spidey\semgrep'
    python -m venv $venv
    & (Join-Path $venv 'Scripts\python.exe') -m pip install --upgrade semgrep
}

New-Item -ItemType Directory -Force $skills | Out-Null
if (Test-Path $link) {
    $item = Get-Item $link -Force
    if ($item.LinkType -ne 'Junction') { throw "$link already exists and is not a link made by this script. Move it first." }
    $item.Delete()  # removes the link only, never what it points to
}
New-Item -ItemType Junction -Path $link -Target $source | Out-Null
Write-Host "Linked $link -> $source"

node (Join-Path $source 'scripts\spidey.mjs') doctor
Write-Host 'In Claude Code, run: /security-spidey'
