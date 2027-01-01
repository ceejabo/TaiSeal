# Thin wrapper: runs the reproducible verification from the repository root.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
if (Get-Command python -ErrorAction SilentlyContinue) {
    python scripts/reproduce.py @args
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    py -3 scripts/reproduce.py @args
} else {
    Write-Host 'ERROR: Python was not found on PATH.'
    exit 2
}
exit $LASTEXITCODE
