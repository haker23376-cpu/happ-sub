@echo off
setlocal
set PYTHONIOENCODING=utf-8
cd /d "%~dp0.."
if not exist "%LOCALAPPDATA%\happ-sub" mkdir "%LOCALAPPDATA%\happ-sub"
python scripts\verify_local.py >> "%LOCALAPPDATA%\happ-sub\verify.log" 2>&1
