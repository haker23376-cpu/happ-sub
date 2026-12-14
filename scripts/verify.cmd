@echo off
rem One verification pass from Russia. Scheduled every minute.
rem If the previous pass is still running, this one exits (see state\verify.lock).
rem Do not put non-ASCII text here: cmd.exe reads this file in the OEM codepage.
setlocal
set PYTHONIOENCODING=utf-8
cd /d "%~dp0.."
if not exist "%LOCALAPPDATA%\happ-sub" mkdir "%LOCALAPPDATA%\happ-sub"
set LOG=%LOCALAPPDATA%\happ-sub\verify.log
for %%F in ("%LOG%") do if %%~zF GTR 10485760 del "%LOG%"
python scripts\verify_local.py --new-limit 1200 --window 5000 --jobs 36 --retries 2 >> "%LOG%" 2>&1
