@echo off
REM Update GenSQL on this PC and open the app.
REM
REM Double-click this file, or run it from a terminal:
REM   tools\update.bat
REM
REM It pulls the latest commits and launches the desktop app.

setlocal
cd /d "%~dp0.."

echo GenSQL updater
echo   folder: %CD%
echo.

where git >nul 2>&1
if errorlevel 1 (
    echo error: git is not installed. Get it from https://git-scm.com/download/win
    pause
    exit /b 1
)

if not exist ".git" (
    echo error: this folder is not a git clone.
    echo        Clone it once with:
    echo        git clone https://github.com/bambooatwork/GenSQL.git %%USERPROFILE%%\GenSQL
    pause
    exit /b 1
)

echo ==^> pulling the latest commits
git pull --ff-only
if errorlevel 1 (
    echo.
    echo Could not fast-forward. You have local changes in this folder:
    git status --short
    echo.
    echo Commit or stash them first, then run this again:
    echo   git stash ^&^& git pull ^&^& git stash pop
    pause
    exit /b 1
)

set PY=python
where python >nul 2>&1
if errorlevel 1 (
    echo error: Python not found. Install it from https://www.python.org/downloads/
    echo        Tick "Add python.exe to PATH" during setup.
    pause
    exit /b 1
)

echo.
echo ==^> checking the toolkit
%PY% -m defense version
if errorlevel 1 (
    echo error: the defense package did not load. Run: %PY% -m pip install -e .
    pause
    exit /b 1
)

echo.
echo ==^> opening the app
%PY% -c "import tkinter" >nul 2>&1
if errorlevel 1 (
    echo tkinter is missing from this Python, so the window cannot open.
    echo Re-run the python.org installer and tick "tcl/tk and IDLE".
    echo You can still use the command line:
    echo   %PY% -m defense quick .
    pause
    exit /b 1
)

%PY% gensql_gui.py
if errorlevel 1 pause
endlocal
