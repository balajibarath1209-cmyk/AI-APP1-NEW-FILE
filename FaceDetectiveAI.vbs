Set sh = CreateObject("WScript.Shell")
sh.CurrentDirectory = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
' make sure the needed packages exist (hidden window, waits)
sh.Run "cmd /c python -c ""import flask, cryptography"" 2>nul || python -m pip install flask cryptography", 0, True
' start the program hidden (it opens the app window by itself and stops when the window is closed)
sh.Run "python app.py", 0, False
