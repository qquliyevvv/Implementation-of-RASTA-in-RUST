@echo off
setlocal
set "REPO_ROOT=%~dp0.."
where wsl.exe >nul 2>nul
if errorlevel 1 (
  echo ERROR: wsl.exe is not available.
  exit /b 1
)
pushd "%REPO_ROOT%"
wsl.exe bash scripts/build_librasta.sh
set "RESULT=%errorlevel%"
popd
exit /b %RESULT%
