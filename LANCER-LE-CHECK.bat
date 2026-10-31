@echo off
title DexCheck - PC Check

rem ============================================================================
rem  Le .bat est le SEUL responsable de l'elevation. S'il n'est pas admin, il se
rem  relance en admin puis quitte l'instance non-admin : une seule fenetre.
rem  DexCheck.ps1 est ensuite appele avec -NoElevate pour qu'il ne relance PAS
rem  une deuxieme fois -- c'est ce double mecanisme d'elevation qui ouvrait une
rem  fenetre qui se refermait aussitot. Le pause final garde la fenetre ouverte
rem  quoi qu'il arrive : rien ne disparait dans le dos du moderateur.
rem ============================================================================

rem Double-clic DANS le zip : Windows n'extrait que ce .bat dans un dossier
rem temporaire, DexCheck.ps1 n'est pas a cote. On le dit en clair, avant l'UAC.
if not exist "%~dp0DexCheck.ps1" (
    echo.
    echo   Le dossier n'est pas extrait.
    echo.
    echo   1. Ferme cette fenetre.
    echo   2. Clic droit sur le fichier .zip telecharge, puis "Extraire tout".
    echo   3. Ouvre le dossier extrait et double-clique LANCER-LE-CHECK.bat.
    echo.
    pause
    exit /b 1
)

rem Chemin complet : cmd cherche d'abord dans le dossier courant, un powershell.bat pose a
rem cote du lanceur prendrait sinon les droits admin.
set "PS51=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"

net session >nul 2>&1
if %errorlevel% neq 0 (
    rem  Le chemin passe par une variable : une apostrophe dans le dossier (O'Brien)
    rem  casserait la commande si on le collait dans le texte.
    set "DEXCHECK_BAT=%~f0"
    "%PS51%" -NoProfile -Command "Start-Process -FilePath $env:DEXCHECK_BAT -Verb RunAs" 2>nul
    rem  "if errorlevel 1" et PAS "if %%errorlevel%% neq 0" : dans un bloc entre
    rem  parentheses, %%errorlevel%% est developpe au PARSING, donc il vaudrait
    rem  encore le code de "net session". "if errorlevel 1" lit la valeur VIVE.
    if errorlevel 1 (
        echo.
        echo   Elevation refusee ou impossible.
        echo   Le check a besoin des droits administrateur pour LIRE le systeme.
        echo   Il ne modifie rien.
        echo.
        echo   Relance ce fichier et clique OUI sur la fenetre bleue de Windows.
        echo.
        pause
    )
    exit /b
)

cd /d "%~dp0"

rem Aucun Unblock-File : retirer la marque "venu d'internet" du dossier effacerait celle
rem des fichiers du joueur (dossier extrait dans Telechargements) avant que la sonde
rem Mark-of-the-Web les lise. -ExecutionPolicy Bypass suffit a lancer le script.

echo.
echo   DEXCHECK - PC CHECK
echo   ==================
echo.
echo   A faire en partage d'ecran avec un responsable Warzup.
echo   Le check LIT ton PC et produit un rapport. Il ne modifie rien.
echo   Ne ferme pas la fenetre avant la fin.
echo.

rem Un seul mode : le check complet. Aucune question.
"%PS51%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0DexCheck.ps1" -NoElevate -NoPause -Deep

echo.
pause
