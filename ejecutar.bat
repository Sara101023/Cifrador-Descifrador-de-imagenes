@echo off
cd /d "%~dp0"
call "%~dp0compilar.bat" || exit /b 1
start "" javaw -cp out interfaz.VentanaPrincipal
