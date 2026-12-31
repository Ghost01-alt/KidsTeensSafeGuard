@echo off
cd /d "%~dp0"
py -m pip install pyinstaller || exit /b 1
py -m PyInstaller --clean KidsTeensSafeGuard.spec
