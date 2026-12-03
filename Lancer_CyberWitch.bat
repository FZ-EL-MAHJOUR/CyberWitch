@echo off
rem CyberWitch - You browse. We protect.
rem First run (or after copying the folder to another PC): creates the virtual
rem environment and installs the dependencies, then starts CyberWitch.
cd /d "%~dp0"
".venv\Scripts\python.exe" -c "import PySide6, watchdog, requests" >nul 2>&1
if errorlevel 1 (
    echo Installation de CyberWitch, merci de patienter...
    if exist ".venv" rmdir /s /q ".venv"
    py -3 -m venv .venv 2>nul || python -m venv .venv
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
)
start "" ".venv\Scripts\pythonw.exe" main.py
