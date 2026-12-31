@echo off
cd /d "%~dp0"
if exist .venv\Scripts\python.exe goto install
where py >nul 2>&1
if errorlevel 1 (python -m venv .venv) else (py -3 -m venv .venv)
:install
.venv\Scripts\python.exe -m pip install -r requirements.txt || goto end
echo Open http://127.0.0.1:5003
.venv\Scripts\python.exe app.py
:end
pause
