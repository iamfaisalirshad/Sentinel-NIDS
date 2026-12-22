@echo off
setlocal
title Sentinel NIDS Launcher

set "PROJECT=%~dp0"
if "%PROJECT:~-1%"=="\" set "PROJECT=%PROJECT:~0,-1%"
set "PY=%PROJECT%\.venv\Scripts\python.exe"
set "DASH=http://127.0.0.1:5000"

cd /d "%PROJECT%"

if not exist "%PROJECT%\main.py" (
    echo ERROR: Project files are missing at %PROJECT%
    pause
    exit /b 1
)

if not exist "%PY%" (
    echo [setup] Creating virtual environment and installing requirements...
    python -m venv .venv
)

if not exist ".env" copy /y ".env.example" ".env" >nul

echo [setup] Checking dependencies...
"%PY%" -m pip install -r requirements.txt >nul

echo.
echo ============================================================
echo  Sentinel NIDS
echo ============================================================
echo  Project  : %PROJECT%
echo  Dashboard: %DASH%
echo.

echo [1/4] Generating fresh demo alerts...
"%PY%" main.py --clear >nul

echo [2/4] Running detection demo...
"%PY%" main.py

echo [3/4] Starting dashboard in a new window...
netstat -ano | findstr "LISTENING" | findstr ":5000" >nul
if errorlevel 1 (
    start "Sentinel NIDS Dashboard" "%PY%" "dashboard\app.py"
) else (
    echo Dashboard is already running on port 5000.
)

echo [4/4] Opening dashboard in your browser...
ping -n 5 127.0.0.1 >nul
if /i not "%~1"=="--no-browser" start "" "%DASH%"

echo.
echo ============================================================
echo  Sentinel NIDS is running.
echo  Browser: %DASH%
echo  To stop: close the "Sentinel NIDS Dashboard" window,
echo           then press any key here.
echo ============================================================
echo.
pause
endlocal
