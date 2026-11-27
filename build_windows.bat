@echo off
setlocal
cd /d "%~dp0"
py -3 -m venv .build-venv
call .build-venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements-desktop.txt
pyinstaller --noconfirm --clean --windowed --name SafeLink --add-data "index.html;." --add-data "styles.css;." --add-data "app.js;." --add-data "analyzer.js;." --hidden-import webview.platforms.edgechromium --collect-all webview desktop.py
if errorlevel 1 exit /b 1
echo.
echo Build complete: dist\SafeLink\SafeLink.exe
echo Distribute the entire dist\SafeLink folder, not just the EXE.
pause
