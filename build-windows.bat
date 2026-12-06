@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title OpenWRT Builder - Build Windows EXE

echo ==========================================
echo          OpenWRT Builder - EXE
echo ==========================================
echo.

where py >nul 2>nul
if errorlevel 1 goto no_python

echo [1/5] Checking Python...
py -3 -c "import sys; print('Python', sys.version); sys.exit(0 if (3, 10) <= sys.version_info[:2] < (3, 16) else 1)"
if errorlevel 1 goto bad_python

if exist ".venv\Scripts\python.exe" goto reuse_venv
echo [2/5] Creating virtual environment...
py -3 -m venv .venv
if errorlevel 1 goto fail
 goto venv_ready

:reuse_venv
echo [2/5] Reusing existing virtual environment...

:venv_ready
echo [3/5] Updating pip...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto fail

echo [4/5] Installing compatible build dependencies...
".venv\Scripts\python.exe" -m pip install --upgrade -r requirements.txt
if errorlevel 1 goto fail

echo [5/5] Building the application...
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean OpenWRT-Builder.spec
if errorlevel 1 goto fail

if not exist "dist\OpenWRT-Builder\OpenWRT-Builder.exe" goto missing_exe

echo.
echo [SUCCESS] Windows application was built:
echo "%CD%\dist\OpenWRT-Builder\OpenWRT-Builder.exe"
echo.
echo Copy the entire dist\OpenWRT-Builder folder to another PC.
pause
exit /b 0

:no_python
echo [ERROR] Python Launcher py.exe was not found.
echo Install Python 3.10 through 3.15 from python.org. This is needed only to build the EXE.
echo Enable Python Launcher during installation.
goto fail

:bad_python
echo [ERROR] Unsupported Python version. Use Python 3.10 through 3.15.
goto fail

:missing_exe
echo [ERROR] PyInstaller finished but the EXE was not found.
goto fail

:fail
echo.
echo [ERROR] Build stopped. The executable was not confirmed as created.
echo Read the error above and run this file again after correcting it.
pause
exit /b 1
