@echo off
setlocal
py -3 "%~dp0wizard.py" %*
if errorlevel 1 pause
