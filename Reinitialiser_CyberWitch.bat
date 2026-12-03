@echo off
rem Remet CyberWitch a zero (historique, alertes, reglages, quarantaine)
rem pour une demonstration : au prochain lancement, l'ecran d'accueil reapparait.
echo Cette operation efface TOUTES les donnees de CyberWitch :
echo historiques, alertes, reglages, cles API et fichiers en quarantaine.
choice /C ON /M "Continuer (O = oui, N = non)"
if errorlevel 2 exit /b
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*CyberWitch*main.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
timeout /t 1 /nobreak >nul
set "D=%LOCALAPPDATA%\CyberWitch"
del /f /q "%D%\cyberwitch.db" "%D%\cyberwitch.db-wal" "%D%\cyberwitch.db-shm" "%D%\cyberwitch.log*" 2>nul
if exist "%D%\quarantine" rmdir /s /q "%D%\quarantine"
echo CyberWitch a ete remis a zero. Lancez Lancer_CyberWitch.bat pour commencer la demo.
pause
