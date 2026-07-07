@echo off
REM ===================================================================
REM  BIOSENTINEL X - one-click Windows build (pure JDK, zero deps)
REM  Produces a self-contained, dependency-free biosentinel-x.jar.
REM  Requires a JDK 17+ on PATH (Temurin 21 recommended).
REM ===================================================================
setlocal enabledelayedexpansion
where javac >nul 2>nul
if errorlevel 1 (
  echo [!] javac not found on PATH.
  echo     Install a JDK 17+ ^(e.g. Eclipse Temurin 21^) and reopen this terminal.
  exit /b 1
)

echo Building biosentinel-x.jar ...
if exist build rmdir /s /q build
mkdir build
REM quote every path (spaces!) and use forward slashes (javac arg-files treat \ as escape)
(for /f "delims=" %%f in ('dir /s /b "%~dp0src\main\java\*.java"') do @(
  set "p=%%f"
  echo "!p:\=/!"
)) > "%~dp0sources.txt"
javac -d "%~dp0build" "@%~dp0sources.txt"
if errorlevel 1 ( echo [!] Compile failed & del "%~dp0sources.txt" & exit /b 1 )
del "%~dp0sources.txt"
jar --create --file "%~dp0biosentinel-x.jar" --main-class com.biosentinel.Main -C "%~dp0build" .
if errorlevel 1 ( echo [!] Packaging failed & exit /b 1 )

echo.
echo [OK] Built biosentinel-x.jar
echo     Run:  java -jar biosentinel-x.jar --web .
echo     Open: http://localhost:8765
endlocal
