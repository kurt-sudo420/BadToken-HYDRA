@echo off
rem HYDRA Live launcher for Windows. Works from cmd.exe and PowerShell; it is a .cmd file,
rem so PowerShell's execution policy (which blocks npm.ps1 and other .ps1 scripts) does not
rem apply and does not need to be changed.
rem
rem   scripts\windows\hydra-live.cmd --check
rem   scripts\windows\hydra-live.cmd --extension-id abcdefghijklmnopabcdefghijklmnop
rem   scripts\windows\hydra-live.cmd --extension-id <id> --build-extension --fixture
rem
rem Python is chosen in this order: %HYDRA_PYTHON%, .venv-browser, .venv, python on PATH, py -3.
setlocal
set "ROOT=%~dp0..\.."
pushd "%ROOT%" || exit /b 1
set "PY="
set "PYARGS="
if defined HYDRA_PYTHON set "PY=%HYDRA_PYTHON%"
if not defined PY if exist ".venv-browser\Scripts\python.exe" set "PY=.venv-browser\Scripts\python.exe"
if not defined PY if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"
if not defined PY (
  where python >nul 2>nul && set "PY=python"
)
if not defined PY (
  where py >nul 2>nul && (set "PY=py" & set "PYARGS=-3")
)
if not defined PY (
  echo [FAIL] Python not found. Install Python 3.10-3.14 from python.org, then run:
  echo        python -m pip install -e ".[browser]"
  popd
  exit /b 1
)
"%PY%" %PYARGS% -m badtoken.browser.launch %*
set "CODE=%ERRORLEVEL%"
popd
exit /b %CODE%
