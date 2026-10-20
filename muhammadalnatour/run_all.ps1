# Starts Services 1, 5, 8 (Sandra Fawaz), Service 2 (Maria El Farran) and Services 3, 4, 9 (Muhammad Al Natour)
# for local development. Service 3 checks assets in Service 2 and sends assignment notifications to Service 8.
# Usage (from anywhere): powershell -ExecutionPolicy Bypass -File muhammadalnatour\run_all.ps1
#   -SandraRoot <dir>  folder containing service1/, service5/, service8/ and service2-mariaelfarran/ (default: repository root)
#   -Hidden            start the servers without console windows (stop them with -Stop)
#   -Stop              stop whatever is listening on ports 5001, 5002, 5003, 5004, 5005, 5008, 5009
param(
    [string]$SandraRoot = (Split-Path $PSScriptRoot -Parent),
    [string]$Password,
    [switch]$Hidden,
    [switch]$Stop
)
$ErrorActionPreference = 'Stop'
$ports = 5001, 5005, 5008, 5002, 5003, 5004, 5009

if ($Stop) {
    foreach ($port in $ports) {
        $listener = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
        if ($listener) { Stop-Process -Id $listener.OwningProcess -Force -Confirm:$false; "Stopped port $port" }
    }
    return
}
$SandraRoot = (Get-Item -LiteralPath $SandraRoot).FullName
if (-not (Test-Path -LiteralPath (Join-Path $SandraRoot 'service1'))) {
    throw "service1/ not found in $SandraRoot. Merge Sandra's branch first or pass -SandraRoot."
}
if (-not $Password) {
    $secure = Read-Host 'Password for seeded users and the service account (12+ characters)' -AsSecureString
    $Password = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
}
if ($Password.Length -lt 12) { throw 'Password must be at least 12 characters.' }

# One secret for every service so Service 1 tokens are accepted everywhere. Kept in instance/ (git-ignored).
$secretFile = Join-Path $PSScriptRoot 'instance\jwt_secret.txt'
if (-not (Test-Path -LiteralPath $secretFile)) {
    New-Item -ItemType Directory -Force (Split-Path $secretFile) | Out-Null
    -join ((1..48) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }) | Set-Content -Encoding ascii $secretFile
}
$env:JWT_SECRET = (Get-Content $secretFile -Raw).Trim()
$env:SEED_PASSWORD = $Password
$env:SERVICE_USERNAME = 'svc_muhammadalnatour'
$env:SERVICE_PASSWORD = $Password
# Services 1 and 8 send their own audit events as this Active administrator (created by the seed below).
$env:AUDIT_ADMIN_USERNAME = 'seed_admin'
# Service 2 accepts Service 1 tokens, so Service 3 checks assets with the service account (no Service 2 login).
Remove-Item Env:ASSET_USERNAME, Env:ASSET_PASSWORD -ErrorAction SilentlyContinue
# Service 2 keeps its default database (service2-mariaelfarran\instance\assets.sqlite3) unless ASSET_DATABASE is set.
if (-not $env:DATABASE_PATH) { $env:DATABASE_PATH = Join-Path $SandraRoot 'database.db' }

# Prefer the py launcher, then a real python.exe; a bare "python" can resolve to a stray file or Store alias.
$launcher = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcherArgs = @('-3')
if (-not $launcher) {
    $launcher = Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notlike '*WindowsApps*' } | Select-Object -First 1
    $launcherArgs = @()
}

function Ensure-Venv($folder) {
    $python = Join-Path $folder '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python)) {
        if (-not $launcher) { throw 'Python 3 not found. Install it from python.org (includes the py launcher).' }
        Write-Host "Creating virtual environment in $folder"
        & $launcher.Source @launcherArgs -m venv (Join-Path $folder '.venv')
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $python)) { throw "Could not create a virtual environment in $folder" }
        & $python -m pip install -q -r (Join-Path $folder 'requirements.txt')
        if ($LASTEXITCODE -ne 0) { throw "pip install failed in $folder" }
    }
    return $python
}

function Start-Server($title, $folder, $python, $arguments) {
    $style = if ($Hidden) { 'Hidden' } else { 'Normal' }
    $command = "`$host.UI.RawUI.WindowTitle = '$title'; & '$python' $arguments"
    Start-Process powershell -WorkingDirectory $folder -WindowStyle $style -ArgumentList '-NoExit', '-Command', $command | Out-Null
    Write-Host "Started $title"
}

$sandraPython = Ensure-Venv $SandraRoot
Push-Location -LiteralPath $SandraRoot
& $sandraPython -m service1.database --seed-test-users | Out-Null
& $sandraPython -m service5.database | Out-Null
& $sandraPython -m service8.database | Out-Null
Pop-Location
Start-Server 'Service 1 - Users (5001)' $SandraRoot $sandraPython '-m service1.app'
Start-Server 'Service 5 - Audit Logs (5005)' $SandraRoot $sandraPython '-m service5.app'
Start-Server 'Service 8 - Notifications (5008)' $SandraRoot $sandraPython '-m service8.app'

$assetFolder = Join-Path $SandraRoot 'service2-mariaelfarran'
if (-not (Test-Path -LiteralPath $assetFolder)) { throw "service2-mariaelfarran/ not found in $SandraRoot." }
$assetPython = Ensure-Venv $assetFolder
Push-Location -LiteralPath $assetFolder
& $assetPython -m flask --app app init-db | Out-Null
& $assetPython -m flask --app app seed-demo-users --password $Password | Out-Null
Pop-Location
Start-Server 'Service 2 - Assets (5002)' $assetFolder $assetPython 'app.py'

foreach ($service in 'service3-incidents', 'service4-threats', 'service9-playbooks') {
    $folder = Join-Path $PSScriptRoot $service
    $python = Ensure-Venv $folder
    Push-Location -LiteralPath $folder
    & $python -m flask --app app init-db | Out-Null
    Pop-Location
    Start-Server $service $folder $python 'app.py'
}

Start-Sleep -Seconds 4
foreach ($port in $ports) {
    $up = [bool](Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
    Write-Host ("Port {0}: {1}" -f $port, $(if ($up) { 'listening' } else { 'NOT listening - check its window' }))
}
Write-Host "Postman: set demo_password to the same password, run folder 0 first (it also creates the Service 2 assets)."
