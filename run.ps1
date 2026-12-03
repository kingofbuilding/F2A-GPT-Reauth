# 启动器：读 .env -> 起 uvicorn。用法：
#   .\run.ps1                 # 按 .env（默认协议重登）
#   .\run.ps1 -Driver cdp     # CDP 重登
#   .\run.ps1 -Driver mock    # 离线演示
#   .\run.ps1 -Driver browser -Port 8899
param(
    [string]$Driver = "",
    [int]$Port = 8899,
    [string]$HostAddr = "127.0.0.1"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$envFile = Join-Path $root ".env"
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile -Encoding UTF8) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
        $idx = $trimmed.IndexOf("=")
        if ($idx -lt 1) { continue }
        $key = $trimmed.Substring(0, $idx).Trim()
        $value = $trimmed.Substring($idx + 1).Trim()
        if ($value) { Set-Item -Path "env:$key" -Value $value }
    }
}

if ($Driver) { $env:REAUTH_DRIVER = $Driver }
if (-not $env:REAUTH_DRIVER) { $env:REAUTH_DRIVER = "protocol" }

Write-Host "driver = $env:REAUTH_DRIVER"
if ($env:REAUTH_PROXY) { Write-Host "proxy  = $env:REAUTH_PROXY" } else { Write-Host "proxy  = (直连)" }
Write-Host "listen = http://$HostAddr`:$Port/"
Write-Host ""

python -m uvicorn app.main:app --host $HostAddr --port $Port --log-level info
