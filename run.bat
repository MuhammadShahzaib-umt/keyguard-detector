@echo off
title KeyGuard
cd /d "%~dp0"
echo Installing/checking dependencies...
python -m pip install -r requirements.txt --quiet --disable-pip-version-check
if errorlevel 1 (
    echo.
    echo Could not install dependencies. Make sure Python 3.9+ is installed
    echo and available on PATH, then try again.
    pause
    exit /b 1
)
echo Starting KeyGuard...
python app.py
pause
