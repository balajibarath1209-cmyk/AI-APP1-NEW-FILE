@echo off
rem Starts Face Detective AI (app.py opens Chrome full screen by itself)
cd /d "%~dp0"
rem Install the needed packages automatically if missing (internet needed only the first time)
python -c "import flask" 2>nul || python -m pip install flask
python -c "import cryptography" 2>nul || python -m pip install cryptography
start "" /min python app.py
