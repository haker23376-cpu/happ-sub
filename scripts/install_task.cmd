@echo off
rem Registers the RU verification in Windows Task Scheduler: every minute.
rem A pass takes a few minutes; while it runs, new launches are skipped,
rem so verification works almost without pauses.
rem Stop: schtasks /Delete /TN "happ-sub-verify" /F
rem Keep this file ASCII-only: cmd.exe reads it in the OEM codepage.
setlocal
set SCRIPT=%~dp0run_hidden.vbs
schtasks /Create /F /TN "happ-sub-verify" /SC MINUTE /MO 1 /TR "wscript.exe \"%SCRIPT%\"" >nul
if errorlevel 1 (
  echo Task creation failed
  exit /b 1
)
echo Task "happ-sub-verify" created: every minute, no window
echo Log: %LOCALAPPDATA%\happ-sub\verify.log
