# Antigravity + Gemini RU Bypass - Windows Installer
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

# --- Настрой под свой репозиторий, если надо ---
$RepoOwner  = 'CarMezz'
$RepoName   = 'antigravity-desktop-rus-bypass'

$InstallDir = Join-Path $env:ProgramData 'AntigravityGeminiRuBypass'
$ExePath    = Join-Path $InstallDir 'antigravity-gemini-ru-bypass.exe'
$ReleaseUrl = "https://github.com/$RepoOwner/$RepoName/releases/latest/download/antigravity-gemini-ru-bypass-windows-x64.exe"

Write-Host '[1/4] Подготовка...' -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# --- 1. Убиваем процессы, держащие файлы ---
Write-Host '[2/4] Останавливаем Antigravity / Gemini...' -ForegroundColor Cyan
foreach ($n in @(
    'Antigravity','Antigravity IDE',
    'language_server_windows_x64','language_server',
    'Gemini','GeminiConnector','GeminiAppLauncher'
)) {
    Get-Process -Name $n -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 500

# --- 2. Скачиваем обходчик ---
Write-Host '[3/4] Скачиваем обходчик...' -ForegroundColor Cyan
$ProgressPreference = 'SilentlyContinue'
Invoke-WebRequest -Uri $ReleaseUrl -OutFile $ExePath -UseBasicParsing
if ((Get-Item $ExePath).Length -lt 500000) {
    Remove-Item $ExePath -Force
    throw "Слишком маленький файл — проверь URL релиза: $ReleaseUrl"
}

# --- 3. Патчим бинарники (Antigravity language_server + GeminiConnector) ---
Write-Host '[4/4] Патчим бинарники...' -ForegroundColor Cyan
& $ExePath patch
if ($LASTEXITCODE -ne 0) { Write-Host '[WARN] Патчер вернул ненулевой код.' -ForegroundColor Yellow }

Write-Host ''
Write-Host '[OK] Готово.' -ForegroundColor Green
Write-Host '   Запуск (патч + прокси + запуск приложения):' -ForegroundColor Yellow
Write-Host "     & '$ExePath' run" -ForegroundColor Yellow
Write-Host '   Только прокси (например, для веб-версии Gemini в браузере):' -ForegroundColor Yellow
Write-Host "     & '$ExePath' proxy" -ForegroundColor Yellow
Write-Host '   Диагностика:' -ForegroundColor Yellow
Write-Host "     & '$ExePath' diag" -ForegroundColor Yellow
Write-Host '   Откат патчей:' -ForegroundColor Yellow
Write-Host "     & '$ExePath' rollback" -ForegroundColor Yellow
