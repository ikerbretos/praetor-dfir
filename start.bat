@echo off
setlocal enabledelayedexpansion
title PRAETOR DFIR - Arranque Zero-Config
cd /d "%~dp0"

set "PYTHON_BIN="

if exist ".venv\Scripts\python.exe" (
    set "PYTHON_BIN=.venv\Scripts\python.exe"
    goto :run_app
)

where python >nul 2>&1
if %errorlevel% equ 0 (
    for /f "delims=" %%P in ('where python') do (
        "%%P" -c "import sys; assert sys.version_info >= (3, 10)" >nul 2>&1
        if !errorlevel! equ 0 (
            set "PYTHON_BIN=%%P"
            goto :create_venv
        )
    )
)

where py >nul 2>&1
if %errorlevel% equ 0 (
    py -3.12 -c "import sys" >nul 2>&1
    if !errorlevel! equ 0 (
        set "PYTHON_BIN=py -3.12"
        goto :create_venv
    )
    py -3 -c "import sys; assert sys.version_info >= (3, 10)" >nul 2>&1
    if !errorlevel! equ 0 (
        set "PYTHON_BIN=py -3"
        goto :create_venv
    )
)

echo [!] Python 3.10+ no detectado en el sistema.
where winget >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] No se encontro winget ni Python. Instala Python 3.12 manualmente desde https://www.python.org/downloads/
    pause
    exit /b 1
)

echo [*] Instalando Python 3.12 automaticamente mediante winget...
winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
if %errorlevel% neq 0 (
    echo [ERROR] Fallo la instalacion automatica de Python 3.12.
    pause
    exit /b 1
)

if exist "%LocalAppData%\Programs\Python\Python312\python.exe" (
    set "PYTHON_BIN=%LocalAppData%\Programs\Python\Python312\python.exe"
) else if exist "%ProgramFiles%\Python312\python.exe" (
    set "PYTHON_BIN=%ProgramFiles%\Python312\python.exe"
) else (
    set "PYTHON_BIN=python"
)

:create_venv
echo [*] Creando entorno virtual aislado en .venv\ ...
%PYTHON_BIN% -m venv .venv
if %errorlevel% neq 0 (
    echo [ERROR] No se pudo crear el entorno virtual .venv\.
    pause
    exit /b 1
)
set "PYTHON_BIN=.venv\Scripts\python.exe"

:run_app
echo [*] Iniciando PRAETOR DFIR con %PYTHON_BIN% ...
"%PYTHON_BIN%" start.py %*
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] PRAETOR DFIR finalizo con codigo %errorlevel%.
    pause
    exit /b %errorlevel%
)
endlocal
