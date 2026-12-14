@echo off
rem Один прогон проверки из России. Запускается планировщиком каждую минуту:
rem если прошлый прогон ещё идёт, новый просто завершается (см. state\verify.lock).
setlocal
set PYTHONIOENCODING=utf-8
cd /d "%~dp0.."
if not exist "%LOCALAPPDATA%\happ-sub" mkdir "%LOCALAPPDATA%\happ-sub"
set LOG=%LOCALAPPDATA%\happ-sub\verify.log
for %%F in ("%LOG%") do if %%~zF GTR 10485760 del "%LOG%"
python scripts\verify_local.py --new-limit 1500 --jobs 20 --retries 2 >> "%LOG%" 2>&1
