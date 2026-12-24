<div align="center">

  <img src="https://www.gstatic.com/antigravity/logos/antigravity-icon__full-color.png" alt="Antigravity / Gemini" width="96" height="96" />

  <h1>Простенький обходняк для Antigravity + Gemini</h1>

  <p>Лёгкий обход региональных ограничений для десктопного <b>Google Antigravity</b> и <b>Gemini</b> (веб + десктоп) на Windows и Linux — без прав администратора, правки <code>hosts</code> и конфликтов с VPN.</p>

  <p><sub>Покрывает: Antigravity IDE, Antigravity language_server, Gemini Desktop (Gemini.exe + GeminiConnector.exe), веб-версию gemini.google.com.</sub></p>

  <br/>

  <a href="https://github.com/CarMezz/antigravity-desktop-rus-bypass/releases/download/v1.1.1/antigravity-gemini-ru-bypass-windows-x64.exe">
    <img src="https://img.shields.io/badge/СКАЧАТЬ_WINDOWS-x64_.EXE-2ea44f?style=for-the-badge" alt="Скачать для Windows x64" height="50" />
  </a>

  <br/><br/>

  <a href="https://github.com/CarMezz/antigravity-desktop-rus-bypass/releases/download/v1.1.1/antigravity-gemini-ru-bypass-linux-x64">
    <img src="https://img.shields.io/badge/Linux-x64-FCC624?style=for-the-badge&logo=linux&logoColor=black" alt="Скачать для Linux x64" height="40" />
  </a>

</div>

<br/>

> [!WARNING]
> **macOS:** свежие сборки с поддержкой Gemini временно не публикуются — раннеры `macos-15-intel` зависают в очереди GitHub Actions.
>
> Пользователям macOS доступна **старая версия v1.1.1** (только Antigravity, **без Gemini**):
> - [macOS Intel x64 (v1.1.1)](https://github.com/CarMezz/antigravity-desktop-rus-bypass/releases/download/v1.1.1/antigravity-ru-bypass-macos-arm64)
> - [macOS Apple Silicon (v1.1.1)](https://github.com/CarMezz/antigravity-desktop-rus-bypass/releases/download/v1.1.1/antigravity-ru-bypass-macos-x64)
>
> Если нужен Gemini на macOS — запусти из исходников:
> ```bash
> python3 antigravity_ru_bypass.py run
> ```
> или собери локально:
> ```bash
> pip install pyinstaller certifi
> pyinstaller --onefile --clean --collect-data certifi --name antigravity-gemini-ru-bypass antigravity_ru_bypass.py
> ```

### Быстрая установка на Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/CarMezz/antigravity-desktop-rus-bypass/main/install.ps1 | iex
