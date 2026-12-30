@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

set "DOUBLE=0"
echo "%cmdcmdline%" | find /i "%~nx0" >nul 2>&1
if not errorlevel 1 set "DOUBLE=1"

set "PS=pwsh"
where pwsh >nul 2>&1
if errorlevel 1 set "PS=powershell"
where %PS% >nul 2>&1
if errorlevel 1 (
  echo [NetCheck] PowerShell not found. Windows PowerShell 5.1 or PowerShell 7 is required.
  pause
  exit /b 1
)

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0NetCheck.ps1" %*
set "RC=%ERRORLEVEL%"

if not "%RC%"=="0" (
  echo.
  echo [NetCheck] Exit code: %RC%
)

if "%DOUBLE%"=="1" (
  echo.
  pause
)

exit /b %RC%
