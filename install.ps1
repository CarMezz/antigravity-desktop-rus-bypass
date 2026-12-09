# Antigravity Desktop RU Bypass - Windows one-line installer
$ErrorActionPreference = 'Stop'

$Repo = if ($env:AG_BYPASS_REPO) { $env:AG_BYPASS_REPO } else { 'CarMezz/antigravity-desktop-rus-bypass' }
$Asset = 'antigravity-ru-bypass-windows-x64.exe'
$Url = "https://github.com/$Repo/releases/latest/download/$Asset"

$InstallDir = Join-Path $env:LOCALAPPDATA 'AntigravityRuBypass'
$ExePath = Join-Path $InstallDir 'antigravity-ru-bypass.exe'
$TmpPath = "$ExePath.tmp"
$CmdPath = Join-Path $InstallDir 'ag-bypass.cmd'

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

Write-Host '[1/3] Preparing install folder...' -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Stop older instance if running
Get-Process -Name 'antigravity-ru-bypass' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host "[2/3] Downloading $Asset from $Repo..." -ForegroundColor Cyan
try {
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $Url -OutFile $TmpPath -UseBasicParsing -Headers @{ 'User-Agent' = 'AntigravityRuBypass-Installer' }
} catch {
    Remove-Item -LiteralPath $TmpPath -Force -ErrorAction SilentlyContinue
    Write-Host ''
    Write-Host '[ERROR] Could not download release binary.' -ForegroundColor Red
    Write-Host "Checked URL: $Url" -ForegroundColor Yellow
    Write-Host 'Make sure a Release tag (e.g. v1.0.0) is published and GitHub Actions finished uploading the .exe.' -ForegroundColor Yellow
    throw
}

# Verify downloaded file is a real Windows PE executable (starts with "MZ")
$bytes = [System.IO.File]::ReadAllBytes($TmpPath)
if ($bytes.Length -lt 1000000 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
    Remove-Item -LiteralPath $TmpPath -Force -ErrorAction SilentlyContinue
    throw 'Downloaded file is not a valid Windows executable.'
}

Move-Item -LiteralPath $TmpPath -Destination $ExePath -Force

# Add `ag-bypass` command wrapper and register in User PATH
Set-Content -LiteralPath $CmdPath -Encoding Ascii -Value "@echo off`r`n`"%~dp0antigravity-ru-bypass.exe`" %*`r`n"

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$parts = @()
if ($userPath) { $parts = $userPath -split ';' | Where-Object { $_ -and $_.Trim() -ne '' } }
if (-not ($parts | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
    $newPath = ($parts + $InstallDir) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
}
if ($env:Path -notlike "*$InstallDir*") {
    $env:Path = "$InstallDir;$env:Path"
}

# Create Desktop shortcut
Write-Host '[3/3] Creating Desktop shortcut...' -ForegroundColor Cyan
try {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $lnkPath = Join-Path $desktop 'Antigravity RU Bypass.lnk'
    $ws = New-Object -ComObject WScript.Shell
    $sc = $ws.CreateShortcut($lnkPath)
    $sc.TargetPath = $ExePath
    $sc.WorkingDirectory = $InstallDir
    $sc.Description = 'Antigravity Desktop RU Bypass (Proxy + Account Patch)'
    $sc.Save()
} catch {
    Write-Host '[WARN] Could not create Desktop shortcut (not critical).' -ForegroundColor Yellow
}

Write-Host ''
Write-Host "[OK] Installed to: $ExePath" -ForegroundColor Green
Write-Host '     You can now run "ag-bypass" in any terminal or use the Desktop shortcut.' -ForegroundColor Green
Write-Host ''

if ($env:AG_NO_LAUNCH -ne '1') {
    & $ExePath
}