[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($null -eq $wsl) {
    throw 'NOT RUN: wsl.exe is unavailable.'
}
$distributions = & wsl.exe --list --quiet 2>$null
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($distributions -join ''))) {
    throw 'NOT RUN: WSL is present but no Linux distribution is installed.'
}

Push-Location $repoRoot
try {
    & wsl.exe bash scripts/run_librasta_interop.sh
    if ($LASTEXITCODE -ne 0) {
        throw "Rust/Librasta interop failed with exit code $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}
