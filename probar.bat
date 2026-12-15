@echo off
cd /d "%~dp0"
call "%~dp0compilar.bat" || exit /b 1
chcp 65001 >NUL
echo.
java -Dstdout.encoding=UTF-8 -cp out pruebas.PruebasMotor
echo.
pause
