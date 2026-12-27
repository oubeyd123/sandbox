@echo off
rem Double-click this file in the test VM. It asks for administrator rights and runs check.ps1.
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%~dp0check.ps1\"'"
