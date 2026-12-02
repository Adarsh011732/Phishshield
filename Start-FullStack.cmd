@echo off
setlocal
cd /d "%~dp0"

if defined PYTHON_BIN goto :check_web
for /f "delims=" %%I in ('where python3.14 2^>nul') do (
  set "PYTHON_BIN=%%I"
  goto :check_web
)
if exist "%LOCALAPPDATA%\Python\bin\python3.14.exe" (
  set "PYTHON_BIN=%LOCALAPPDATA%\Python\bin\python3.14.exe"
) else (
  for /f "delims=" %%I in ('where python 2^>nul') do (
    set "PYTHON_BIN=%%I"
    goto :check_web
  )
)

:check_web
if not exist "frontend\web\dist\index.html" (
  echo Building React + Three.js production bundle...
  call npm --prefix frontend\web run build || exit /b 1
)

echo Launching AR-XAI Full-Stack Server on http://127.0.0.1:3000 (supervises Python ML Engine on 127.0.0.1:8000)...
set "ML_SERVICE_URL=http://127.0.0.1:8000"
set "PORT=3000"
set "ARXAI_ENABLE_WEB_PYTEST=1"
node server\index.js
