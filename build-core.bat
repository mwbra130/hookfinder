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
copy /y "target\release\hookfinder-core.exe" "%~dp0core\core.exe" >nul 2>nul
if errorlevel 1 copy /y "target\release\core.exe" "%~dp0core\core.exe"
echo Built core\core.exe
pause
endlocal
