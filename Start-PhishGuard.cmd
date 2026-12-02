@echo off
setlocal
cd /d "%~dp0"
set "PY_CMD="
where python3.14 >nul 2>nul && set "PY_CMD=python3.14"
if not defined PY_CMD (
  if exist "%LOCALAPPDATA%\Python\bin\python3.14.exe" (
    set "PY_CMD=%LOCALAPPDATA%\Python\bin\python3.14.exe"
  ) else (
    where python >nul 2>nul && set "PY_CMD=python"
  )
)
if not defined PY_CMD set "PY_CMD=py -3"
"%PY_CMD%" -m uvicorn arxai.api:app --app-dir backend --host 127.0.0.1 --port 8765 --limit-concurrency 16 --no-access-log
if errorlevel 1 (
  echo Startup failed. Check the error above. To install dependencies run "%PY_CMD%" -m pip install -r backend\requirements.txt
  pause
  exit /b 1
)
