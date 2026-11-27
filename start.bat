@echo off
REM ===============================================================
REM  PhishTrace - start backend (port 8000) and frontend (port 5173)
REM  Two new windows open. Close them to stop the app.
REM ===============================================================
cd /d "%~dp0"

if not exist backend\.venv (
  echo Please run setup.bat first.
  pause
  exit /b 1
)

start "PhishTrace Backend" cmd /k "cd /d %~dp0backend && call .venv\Scripts\activate.bat && python -m uvicorn app.main:app --port 8000"
start "PhishTrace Frontend" cmd /k "cd /d %~dp0frontend && npm run dev"

echo Waiting for the servers to start...
timeout /t 6 /nobreak >nul
start "" http://localhost:5173
echo PhishTrace is running at http://localhost:5173
