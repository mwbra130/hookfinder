@echo off
setlocal
cd /d "%~dp0"
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (where python >nul 2>nul && set "PY=python")
if not defined PY (where python3 >nul 2>nul && set "PY=python3")
if not defined PY (
  echo Python was not found.
  echo Install Python 3.10 or newer from https://www.python.org/downloads/
  echo During install, tick "Add python.exe to PATH", then double-click start.bat again.
  pause
  exit /b 1
)
echo Starting HookFinder with %PY% ...
%PY% "%~dp0app.py" %*
if errorlevel 1 (
  echo.
  echo HookFinder stopped with an error. See the message above.
  pause
)
endlocal
