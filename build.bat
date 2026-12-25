@echo off
setlocal
cd /d %~dp0
python -m pip install --upgrade pip
python -m pip install -r requirements.txt pyinstaller
python -m PyInstaller --clean --noconfirm killsis-pass.spec
copy /y config.example.json dist\config.json >nul
copy /y words.txt dist\words.txt >nul
echo Done. dist\killsis-pass.exe
endlocal
