@echo off
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0quickstart.ps1" %*
set "EXITCODE=%ERRORLEVEL%"
if not "%EXITCODE%"=="0" (
  echo.
  echo Setup stopped with exit code %EXITCODE%. Review the messages above.
)
if "%~1"=="" pause
exit /b %EXITCODE%
