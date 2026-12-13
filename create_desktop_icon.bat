@echo off
rem Run this ONCE. It puts a "Face Detective AI" icon (TechNova logo) on your Desktop and in the Start menu.
cd /d "%~dp0"
powershell -NoProfile -Command "Get-ChildItem -LiteralPath '%~dp0' -File | Unblock-File; $ico='%~dp0logo.ico'; $dirs=@([Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('DesktopDirectory'),($env:USERPROFILE+'\Desktop'),($env:OneDrive+'\Desktop'),($env:OneDriveConsumer+'\Desktop'),($env:OneDriveCommercial+'\Desktop'),[Environment]::GetFolderPath('Programs')) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique; foreach($d in $dirs){ $s=(New-Object -ComObject WScript.Shell).CreateShortcut($d+'\Face Detective AI.lnk'); $s.TargetPath='wscript.exe'; $q=[char]34; $s.Arguments=$q+'%~dp0FaceDetectiveAI.vbs'+$q; $s.WorkingDirectory='%~dp0'; $s.WindowStyle=7; if(Test-Path $ico){$s.IconLocation=$ico}; $s.Save(); Write-Host ('Created: '+$d) }"
echo.
echo Done. The icon was created in the folders listed above.
echo Double-click it: the program starts and the app opens. Close the app: the program stops.
echo Also type  Face Detective AI  in the Windows Start search to find it.
pause
