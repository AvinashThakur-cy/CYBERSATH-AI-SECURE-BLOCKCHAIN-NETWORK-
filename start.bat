@echo off
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" (
    set "PYTHON=%CD%\.venv\Scripts\python.exe"
) else (
    where python >nul 2>nul
    if errorlevel 1 (
        echo Python was not found. Install Python and the requirements in requirements.txt first.
        pause
        exit /b 1
    )
    set "PYTHON=python"
)

"%PYTHON%" -c "import json,urllib.request; d=json.load(urllib.request.urlopen('http://127.0.0.1:8000/api/health',timeout=2)); raise SystemExit(0 if d.get('service')=='cybersathi' and d.get('status')=='ok' and d.get('analysis_engine')=='ready' else 1)" >nul 2>nul
if not errorlevel 1 goto open_dashboard

echo Starting the CYBERSATHI backend...
start "CYBERSATHI Backend" /min "%PYTHON%" -m uvicorn app.main:app --host 127.0.0.1 --port 8000

for /L %%i in (1,1,30) do (
    "%PYTHON%" -c "import json,urllib.request; d=json.load(urllib.request.urlopen('http://127.0.0.1:8000/api/health',timeout=1)); raise SystemExit(0 if d.get('service')=='cybersathi' and d.get('status')=='ok' and d.get('analysis_engine')=='ready' else 1)" >nul 2>nul
    if not errorlevel 1 goto open_dashboard
    "%PYTHON%" -c "import time; time.sleep(1)"
)

echo CYBERSATHI did not become ready. Check the backend window for errors.
echo Make sure dependencies are installed with: "%PYTHON%" -m pip install -r requirements.txt
pause
exit /b 1

:open_dashboard
echo CYBERSATHI backend is ready. Opening the dashboard...
start "" "http://127.0.0.1:8000/"
exit /b 0
