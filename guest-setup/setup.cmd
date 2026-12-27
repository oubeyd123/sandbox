@echo off
rem Double-click this file in the VM sbx-setup. It asks for administrator rights and does everything.
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%~dp0setup-all.ps1\"'"
if errorlevel 1 (
  echo.
  echo The setup did not start. Double-click setup.cmd again and answer Yes.
  pause
)
