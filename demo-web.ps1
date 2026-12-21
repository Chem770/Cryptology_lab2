$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$release = Join-Path $root "build\project_02_source\Release"
$server = Join-Path $release "note_server.exe"
$web = Join-Path $release "note_web.exe"

if (-not (Test-Path $server) -or -not (Test-Path $web)) {
  Write-Error "Chua thay note_server.exe hoac note_web.exe. Build Release truoc."
}

$demo = Join-Path $env:TEMP ("note-share-web-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $demo | Out-Null
$vault = Join-Path $demo "vaults"
New-Item -ItemType Directory -Path $vault | Out-Null

$serverProc = Start-Process -FilePath $server -ArgumentList "8080" -WorkingDirectory $demo -PassThru -WindowStyle Minimized
Start-Sleep -Seconds 1
if ($serverProc.HasExited) {
  Write-Error "note_server khong chay duoc. Kiem tra cong 8080."
}

$webProc = Start-Process -FilePath $web -ArgumentList @("--server", "http://127.0.0.1:8080", "--port", "8081", "--vault-dir", $vault) -WorkingDirectory $demo -PassThru -WindowStyle Minimized
Start-Sleep -Seconds 1
if ($webProc.HasExited) {
  Stop-Process -Id $serverProc.Id -Force
  Write-Error "note_web khong chay duoc. Kiem tra cong 8081."
}

Start-Process "http://127.0.0.1:8081"
Write-Host "Demo dang chay: http://127.0.0.1:8081"
Write-Host "Vault demo: $vault"
Write-Host "Nhan Enter de tat server va trang web."
[void][System.Console]::ReadLine()

foreach ($proc in @($webProc, $serverProc)) {
  if (-not $proc.HasExited) {
    Stop-Process -Id $proc.Id -Force
  }
}
