' Start xray.exe (xray-rs) without a console window.
' Usage: double-click, or: wscript xray_no_window.vbs [config.json]
' The config defaults to config.json next to this script.
Dim shell, fso, scriptDir, config
Set shell = CreateObject("Wscript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
If WScript.Arguments.Count > 0 Then
    config = WScript.Arguments(0)
Else
    config = scriptDir & "\config.json"
End If
shell.CurrentDirectory = scriptDir
shell.Run """" & scriptDir & "\xray.exe"" run -config """ & config & """", 0, False
