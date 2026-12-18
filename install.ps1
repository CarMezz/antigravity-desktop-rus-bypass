# Antigravity RU Bypass - Windows Installer (rewritten)
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$InstallDir = Join-Path $env:ProgramData 'AntigravityRuBypass'
$PatchTool  = Join-Path $InstallDir 'agy-unlock-analog.exe'
$ProxyExe   = Join-Path $InstallDir 'AgyConnect-Windows-PC.exe'

Write-Host '[1/5] Подготовка...' -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# --- 1. Убиваем процессы, держащие файлы (корень файловых блокировок) ---
Write-Host '[2/5] Останавливаем процессы Antigravity...' -ForegroundColor Cyan
foreach ($n in @('Antigravity','Antigravity IDE','language_server_windows_x64','language_server')) {
    Get-Process -Name $n -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 500

# --- 2. Скачиваем и проверяем upstream-утилиты ---
Write-Host '[3/5] Скачиваем патчер и прокси...' -ForegroundColor Cyan
function Download-Checked($url, $out, $minSize) {
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing
    if ((Get-Item $out).Length -lt $minSize) { Remove-Item $out -Force; throw "Слишком маленький файл: $url" }
}
Download-Checked 'https://github.com/trustybird/agy-unlock/releases/latest/download/agy-unlock-analog-windows.exe' $PatchTool 500000
Download-Checked 'https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Windows-PC.exe' $ProxyExe 5000000

# --- 3. Патчим клиент (уже под админом и после kill) ---
Write-Host '[4/5] Патчим бинарники Antigravity...' -ForegroundColor Cyan
& $PatchTool unlock
if ($LASTEXITCODE -ne 0) { Write-Host '[WARN] Патчер вернул ненулевой код.' -ForegroundColor Yellow }

# --- 4. Поднимаем локальный селективный MITM-прокси ---
Write-Host '[5/5] Запускаем локальный прокси...' -ForegroundColor Cyan
Start-Process -FilePath $ProxyExe -ArgumentList '--no-browser' -WindowStyle Hidden

Write-Host ''
Write-Host '[OK] Готово. Запускайте Antigravity.' -ForegroundColor Green
Write-Host '     Если вход всё ещё падает: agy-unlock-analog doctor' -ForegroundColor Yellow
