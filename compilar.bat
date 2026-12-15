@echo off
cd /d "%~dp0"
where javac >NUL 2>NUL || (echo No se encontro javac. Instala el JDK 21 o superior. & pause & exit /b 1)
if exist out rmdir /s /q out
rem Se usan rutas relativas (sin acentos) para que la "i" con acento de la carpeta no cause errores.
rem Con -sourcepath, javac compila tambien todas las clases que usan estas dos.
javac --release 21 -encoding UTF-8 -d out -sourcepath src src\interfaz\VentanaPrincipal.java src\pruebas\PruebasMotor.java
if errorlevel 1 (echo. & echo Error al compilar. Revisa el mensaje de arriba. & pause & exit /b 1)
echo Compilado correctamente en la carpeta out
