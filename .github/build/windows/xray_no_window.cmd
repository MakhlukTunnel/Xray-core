@echo off
rem Start xray.exe (xray-rs) without a console window.
rem Usage: xray_no_window.cmd [config.json]
rem The config defaults to config.json next to this script; pass a path
rem as the first argument to use a different file.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0xray_no_window.ps1" %*
