# Windows helper for run_all.py: creates .venv on first use, then starts all nine services.
# Usage: powershell -ExecutionPolicy Bypass -File run_all.ps1 [-Password <12+ chars>] [-Stop]
param([string]$Password, [switch]$Stop)
$ErrorActionPreference = 'Stop'
if ($Stop) {
    foreach ($port in 5001..5009) {
        $listener = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
        if ($listener) { Stop-Process -Id $listener.OwningProcess -Force -Confirm:$false; "Stopped port $port" }
    }
    return
}
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    # Prefer the py launcher; a bare "python" can resolve to the Microsoft Store alias.
    $launcher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($launcher) { & $launcher.Source -3 -m venv (Join-Path $PSScriptRoot '.venv') }
    else { & python -m venv (Join-Path $PSScriptRoot '.venv') }
    & $python -m pip install -q -r (Join-Path $PSScriptRoot 'requirements.txt')
    if ($LASTEXITCODE -ne 0) { throw 'pip install failed' }
}
if ($Password) { $env:TEAM_PASSWORD = $Password }
& $python (Join-Path $PSScriptRoot 'run_all.py')
