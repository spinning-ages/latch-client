' Latch launcher — starts the app with no console window at all.
' Double-click this file (or make a shortcut to it) to run Latch.
Dim fso, shell, here, electron
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
here = fso.GetParentFolderName(WScript.ScriptFullName)
electron = here & "\node_modules\electron\dist\electron.exe"

If Not fso.FileExists(electron) Then
    ' First run: install dependencies (shows a console only this once).
    shell.CurrentDirectory = here
    shell.Run "cmd /c npm install", 1, True
End If

' Launch detached and hidden (no console flash).
shell.Run """" & electron & """ """ & here & """", 0, False
