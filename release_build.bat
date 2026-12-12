@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"
cd /d "%PROJECT_ROOT%"

echo ============================================================
echo   MULTI VERSE RS v2.1.6 - CARGO TEST, RELEASE ^& INNO SETUP
echo ============================================================
echo Project: "%PROJECT_ROOT%"
echo.

if exist "%USERPROFILE%\.cargo\bin" (
    set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
)
for /d %%D in ("%LOCALAPPDATA%\Microsoft\WinGet\Packages\BrechtSanders.WinLibs*") do (
    if exist "%%~fD\mingw64\bin" (
        set "PATH=%%~fD\mingw64\bin;%PATH%"
    )
)

where cargo >nul 2>nul
if errorlevel 1 (
    echo [ERROR] cargo not found. Install Rust rustup first.
    exit /b 1
)

echo [1/4] Running cargo test...
cargo test
if errorlevel 1 (
    echo [ERROR] Tests failed. Aborting build!
    exit /b 1
)
echo [OK] All tests passed.
echo.

echo [2/4] Building Rust release binary...
taskkill /F /IM "Multi Verse RS.exe" >nul 2>nul
cargo build --release
if errorlevel 1 (
    echo [ERROR] cargo build --release failed!
    exit /b 1
)
echo [OK] Built target\release\multi_verse_rs.exe.
echo.

echo [3/4] Packaging dist\Multi Verse RS and embedding icon...
set "DIST_DIR=%PROJECT_ROOT%\dist\Multi Verse RS"
if not exist "%DIST_DIR%" mkdir "%DIST_DIR%"

copy /Y "%PROJECT_ROOT%\target\release\multi_verse_rs.exe" "%DIST_DIR%\Multi Verse RS.exe" >nul
if errorlevel 1 (
    echo [ERROR] Failed to copy executable to "%DIST_DIR%\Multi Verse RS.exe".
    exit /b 1
)

if exist "%PROJECT_ROOT%\assets\icons\app_icon.ico" (
    "%PROJECT_ROOT%\target\release\multi_verse_rs.exe" --embed-icon "%DIST_DIR%\Multi Verse RS.exe" "%PROJECT_ROOT%\assets\icons\app_icon.ico"
    if errorlevel 1 (
        echo [WARN] Could not embed app_icon.ico into exe.
    ) else (
        echo [OK] Embedded app_icon.ico into dist\Multi Verse RS\Multi Verse RS.exe.
    )
)

if exist "%PROJECT_ROOT%\assets\bg" (
    if exist "%DIST_DIR%\assets\bg" rmdir /s /q "%DIST_DIR%\assets\bg"
    xcopy /E /I /Y /Q "%PROJECT_ROOT%\assets\bg" "%DIST_DIR%\assets\bg" >nul
)

if exist "%PROJECT_ROOT%\assets\icons" (
    if exist "%DIST_DIR%\assets\icons" rmdir /s /q "%DIST_DIR%\assets\icons"
    xcopy /E /I /Y /Q "%PROJECT_ROOT%\assets\icons" "%DIST_DIR%\assets\icons" >nul
    echo [OK] Synced assets\icons to dist\Multi Verse RS\assets\icons.
)
echo [OK] Release ready at dist\Multi Verse RS\Multi Verse RS.exe.
echo.

echo [4/4] Checking for ISCC.exe...
set "ISCC_EXE="
for %%P in (
    "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
    "%ProgramFiles%\Inno Setup 6\ISCC.exe"
    "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
) do (
    if exist "%%~P" (
        set "ISCC_EXE=%%~P"
        goto :found_iscc
    )
)

where ISCC.exe >nul 2>nul
if not errorlevel 1 (
    for /f "delims=" %%W in ('where ISCC.exe') do (
        set "ISCC_EXE=%%~W"
        goto :found_iscc
    )
)

:found_iscc
if not defined ISCC_EXE (
    echo [WARN] ISCC.exe not found. Steps 1-3 complete; install Inno Setup to build installer.
    exit /b 0
)

set "ISS_FILE=%PROJECT_ROOT%\installer\Multi Verse RS.iss"
if not exist "%ISS_FILE%" (
    echo [WARN] Missing "%ISS_FILE%", skipping Inno Setup.
    exit /b 0
)

"%ISCC_EXE%" "%ISS_FILE%"
if errorlevel 1 (
    echo [ERROR] Inno Setup build failed!
    exit /b 1
)

echo ============================================================
echo   DONE! Check dist\Multi Verse RS and dist\installer
echo ============================================================
exit /b 0
