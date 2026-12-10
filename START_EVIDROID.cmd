@echo off
setlocal
cd /d "%~dp0"
if defined EVIDROID_PYTHON (
  "%EVIDROID_PYTHON%" "app\server.py"
  goto finish
)
if exist "%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" (
  "%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" "app\server.py"
  goto finish
)
py -3 "app\server.py"
:finish
if errorlevel 1 pause
endlocal
