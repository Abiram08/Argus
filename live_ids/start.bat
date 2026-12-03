@echo off
cd /d "%~dp0"
if exist .venv\installed.ok goto :run
echo First run: installing packages...
py -3.12 -m venv .venv || goto :fail
.venv\Scripts\python -m pip install -r requirements.txt || goto :fail
echo ok> .venv\installed.ok
:run
echo Starting Argus. Keep this window open.
.venv\Scripts\python server.py --open
pause
exit /b
:fail
echo Install failed. Is Python 3.12 installed and are you online?
pause
