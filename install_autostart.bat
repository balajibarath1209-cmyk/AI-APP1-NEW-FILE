@echo off
rem Run this ONCE. After that the app starts by itself every time this computer starts.
cd /d "%~dp0"
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Startup')+'\FaceDetectiveAI.lnk'); $s.TargetPath='%~dp0start_face_app.bat'; $s.WorkingDirectory='%~dp0'; $s.WindowStyle=7; $s.Save()"
echo.
echo Done. The app will now start automatically when this computer starts.
pause
