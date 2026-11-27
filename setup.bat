@echo off
REM ===============================================================
REM  PhishTrace - one-time setup for Windows
REM  Installs Python and Node.js dependencies.
REM ===============================================================
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python was not found. Install Python 3.10+ from https://www.python.org/downloads/
  echo         and tick "Add python.exe to PATH" during installation.
  pause
  exit /b 1
)
where npm >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js was not found. Install the LTS version from https://nodejs.org/
  pause
  exit /b 1
)

echo.
echo === [1/3] Creating Python virtual environment ===
cd backend
if not exist .venv python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
if errorlevel 1 ( echo [ERROR] pip install failed. & pause & exit /b 1 )
if not exist .env copy .env.example .env >nul
call deactivate
cd ..

echo.
echo === [2/3] Installing frontend packages ===
cd frontend
call npm install
if errorlevel 1 ( echo [ERROR] npm install failed. & pause & exit /b 1 )
cd ..

echo.
echo === [3/3] Done! ===
echo Run start.bat to launch PhishTrace.
pause
