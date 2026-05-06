@echo off
REM Launches the STIG GUI tool with execution policy bypass.
REM Right-click and "Run as administrator" to enable automated fixes.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Apply-StigGui.ps1" %*
