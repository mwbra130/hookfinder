@echo off
setlocal
cd /d "%~dp0core"
where cargo >nul 2>nul
if errorlevel 1 (
  echo Rust/cargo was not found. Install from https://rustup.rs then run this again.
  echo HookFinder still works without it: the Python fallback scanner is used.
  pause
  exit /b 1
)
cargo build --release
if errorlevel 1 (
  echo Core build failed. HookFinder still works with the Python fallback scanner.
  pause
  exit /b 1
)
if not exist "target\release\hookfinder-core.exe" (
  echo Build finished but target\release\hookfinder-core.exe was not found.
  echo HookFinder still works with the Python fallback scanner.
  pause
  exit /b 1
)
copy /y "target\release\hookfinder-core.exe" "%~dp0core\core.exe" >nul
if errorlevel 1 (
  echo Copying core.exe failed. Close HookFinder if it is running, then try again.
  pause
  exit /b 1
)
echo Built core\core.exe
pause
endlocal
