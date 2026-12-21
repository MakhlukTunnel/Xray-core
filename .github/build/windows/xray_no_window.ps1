# Start xray.exe (xray-rs) without a console window.
# Usage: .\xray_no_window.ps1 [-Config <path>]
# The config defaults to config.json next to this script.
param(
    [string]$Config = (Join-Path $PSScriptRoot "config.json")
)

$exe = Join-Path $PSScriptRoot "xray.exe"
if (-not (Test-Path $exe)) {
    Write-Error "xray.exe not found next to this script: $exe"
    exit 1
}
if (-not (Test-Path $Config)) {
    Write-Error "config file not found: $Config"
    exit 1
}

Start-Process -FilePath $exe `
    -ArgumentList @("run", "-config", $Config) `
    -WorkingDirectory $PSScriptRoot `
    -WindowStyle Hidden
