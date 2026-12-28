@echo off
setlocal
cd /d "%~dp0"
set "PY="
call :probe "py -3.13"
if not defined PY call :probe "py -3.12"
if not defined PY call :probe "py -3.11"
if not defined PY call :probe "py -3.10"
if not defined PY call :probe "py -3"
if not defined PY call :probe "python"
if not defined PY call :probe "python3"
if not defined PY (
  echo Python 3.10 or newer was not found.
  echo Install Python 3.10 or newer from https://www.python.org/downloads/
  echo During install, tick "Add python.exe to PATH", then double-click start.bat again.
  pause
  exit /b 1
)
echo Starting HookFinder with %PY% ...
%PY% "%~dp0app.py" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo HookFinder stopped with an error. See the message above.
  pause
)
endlocal & exit /b %RC%

:probe
set "CAND=%~1"
%CAND% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if not errorlevel 1 set "PY=%CAND%"
exit /b 0
