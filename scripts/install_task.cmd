@echo off
rem Регистрирует проверку из России в планировщике Windows: раз в минуту.
rem Прогон занимает несколько минут; пока он идёт, новые запуски пропускаются,
rem поэтому проверка работает фактически без пауз.
rem Остановить: schtasks /Delete /TN "happ-sub-verify" /F
setlocal
set SCRIPT=%~dp0run_hidden.vbs
schtasks /Create /F /TN "happ-sub-verify" /SC MINUTE /MO 1 /TR "wscript.exe \"%SCRIPT%\"" >nul
if errorlevel 1 (
  echo Не удалось создать задачу
  exit /b 1
)
echo Задача "happ-sub-verify" создана: каждую минуту, без окна
echo Лог: %LOCALAPPDATA%\happ-sub\verify.log
