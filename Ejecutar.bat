@echo off
REM Abre el Buscador de Sesiones sin que lo bloquee la politica de ejecucion de PowerShell.
REM El script pide permisos de administrador por si solo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0V.20.ps1"
