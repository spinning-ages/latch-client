@echo off
rem Launches Latch directly (no npm, no lingering window) and exits.
set "EXE=%~dp0node_modules\electron\dist\electron.exe"
if not exist "%EXE%" (
  echo Installing dependencies, one moment...
  call npm install || (echo npm install failed - is Node.js installed? & pause & exit /b 1)
)
start "" "%EXE%" "%~dp0."
exit
