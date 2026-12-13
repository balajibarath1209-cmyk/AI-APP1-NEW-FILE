@echo off
rem OPTIONAL: builds a real Windows program (FaceDetectiveAI.exe). Needs internet the first time.
cd /d "%~dp0"
python -m pip install pyinstaller flask cryptography
python -m PyInstaller --noconfirm --onedir --noconsole --icon logo.ico --name FaceDetectiveAI --hidden-import cryptography app.py
for %%F in (index.html titles.json logo.png ironman.png logo.ico phone_pin.txt admin_password.txt faces.json faces.db visits.csv) do if exist "%%F" copy /y "%%F" "dist\FaceDetectiveAI\" >nul
if exist photos xcopy /e /i /y photos "dist\FaceDetectiveAI\photos" >nul
echo.
echo Done. Your program: dist\FaceDetectiveAI\FaceDetectiveAI.exe  (double-click it)
pause
