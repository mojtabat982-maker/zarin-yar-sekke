@echo off
cd /d "%~dp0"
python -m pip install -r requirements.txt
if errorlevel 1 (
  echo Could not install dependencies. Check Python and internet connection.
  pause
  exit /b 1
)
python -m uvicorn main:app --host 127.0.0.1 --port 8000
pause
