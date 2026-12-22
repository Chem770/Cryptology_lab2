$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$releaseCandidates = @(
  (Join-Path $scriptDir "build\Release"),
  (Join-Path $scriptDir "..\build\Release"),
  (Join-Path $scriptDir "build\project_02_source\Release"),
  (Join-Path $scriptDir "..\build\project_02_source\Release")
)
$release = $releaseCandidates | Where-Object {
  (Test-Path (Join-Path $_ "note_server.exe")) -and (Test-Path (Join-Path $_ "note_web.exe"))
} | Select-Object -First 1
$server = if ($release) { Join-Path $release "note_server.exe" } else { $null }
$web = if ($release) { Join-Path $release "note_web.exe" } else { $null }

if (-not $server -or -not $web) {
  Write-Error "Chua thay note_server.exe hoac note_web.exe. Build Release truoc."
}

function Test-LocalPort([int]$Port) {
  $client = [System.Net.Sockets.TcpClient]::new()
  try {
    $client.Connect("127.0.0.1", $Port)
    return $true
  } catch {
    return $false
  } finally {
    $client.Dispose()
  }
}

if (Test-LocalPort 8081) {
  Write-Error "Cong 8081 dang ban. Tat note_web cu roi chay lai."
}

$demo = Join-Path $env:TEMP ("note-share-web-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $demo | Out-Null
$vault = Join-Path $demo "vaults"
New-Item -ItemType Directory -Path $vault | Out-Null

$serverProc = $null
if (Test-LocalPort 8080) {
  Write-Host "Cong 8080 dang mo. Dung may chu san co, khong bat them note_server."
} else {
  $serverProc = Start-Process -FilePath $server -ArgumentList "8080" -WorkingDirectory $demo -PassThru -WindowStyle Minimized
  Start-Sleep -Seconds 1
  if ($serverProc.HasExited) {
    Write-Error "note_server khong chay duoc. Kiem tra cong 8080."
  }
}

$webProc = Start-Process -FilePath $web -ArgumentList @("--server", "http://127.0.0.1:8080", "--port", "8081", "--vault-dir", $vault) -WorkingDirectory $demo -PassThru -WindowStyle Minimized
Start-Sleep -Seconds 1
if ($webProc.HasExited) {
  if ($serverProc -and -not $serverProc.HasExited) {
    Stop-Process -Id $serverProc.Id -Force
  }
  Write-Error "note_web khong chay duoc. Kiem tra cong 8081."
}

Start-Process "http://127.0.0.1:8081"
Write-Host "Demo dang chay: http://127.0.0.1:8081"
Write-Host "Vault demo: $vault"
Write-Host "Nhan Enter de tat trang web."
if ($serverProc) {
  Write-Host "May chu do script bat cung se tat theo."
} else {
  Write-Host "May chu 8080 dang chay tu truoc se duoc giu nguyen."
}
[void][System.Console]::ReadLine()

if ($webProc -and -not $webProc.HasExited) {
  Stop-Process -Id $webProc.Id -Force
}
if ($serverProc -and -not $serverProc.HasExited) {
  Stop-Process -Id $serverProc.Id -Force
}
