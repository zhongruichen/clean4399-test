@echo off
setlocal
chcp 65001 >nul 2>&1
cd /d "%~dp0"
set "MODE=%~1"
set "EXTRA_ARG=%~2"
setlocal EnableDelayedExpansion

echo ========================================================================
echo  Clean4399Launcher + SafeLaunchGuard - Native Windows 32-bit Build
echo  Note: Strictly NO UPX packing. Static runtime linkage enabled.
echo ========================================================================
echo.

set "LAUNCHER_TARGET=Clean4399Launcher.exe"
set "GUARD_TARGET=SafeLaunchGuard.exe"
set "EXPECTED_VERSION=3.3.50.0"
set "OBJ_DIR=obj"
set "LAUNCHER_OBJ_DIR=%OBJ_DIR%\launcher"
set "GUARD_OBJ_DIR=%OBJ_DIR%\guard"

set "LAUNCHER_SRCS=src\main.cpp src\config.cpp src\credential_store.cpp src\game_resolver.cpp src\browser_host.cpp src\game_window.cpp src\game_tools.cpp src\launcher_ui.cpp src\flash_isolator.cpp src\time_scale.cpp"
set "GUARD_SRCS=guard\guard_main.cpp guard\job_sandbox.cpp guard\session_cleaner.cpp guard\cold_storage.cpp"

if not "!EXTRA_ARG!"=="" (
    echo [ERROR] Too many arguments: "!EXTRA_ARG!"
    goto :PRINT_USAGE_ERR
)

if not "!MODE!"=="" (
    if /I "!MODE!"=="mingw" goto :PREPARE_MINGW
    if /I "!MODE!"=="msvc" goto :PREPARE_MSVC
    if /I "!MODE!"=="-h" goto :PRINT_USAGE_OK
    if /I "!MODE!"=="--help" goto :PRINT_USAGE_OK
    if "!MODE!"=="/?" goto :PRINT_USAGE_OK
    echo [ERROR] Unknown argument: "!MODE!"
    goto :PRINT_USAGE_ERR
)

if not exist "%LAUNCHER_OBJ_DIR%" mkdir "%LAUNCHER_OBJ_DIR%"
if not exist "%GUARD_OBJ_DIR%" mkdir "%GUARD_OBJ_DIR%"

rem Auto-detect toolchain: prefer 32-bit MinGW-w64, then MSVC, then generic g++
where i686-w64-mingw32-g++ >nul 2>&1
if %ERRORLEVEL%==0 goto :BUILD_MINGW

where cl.exe >nul 2>&1
if %ERRORLEVEL%==0 goto :BUILD_MSVC

call :TRY_INIT_MSVC
if %ERRORLEVEL%==0 goto :BUILD_MSVC

where g++ >nul 2>&1
if %ERRORLEVEL%==0 goto :BUILD_MINGW

echo [ERROR] No supported C++ compiler found in PATH.
echo         Please install one of the following:
echo           1) MinGW-w64 32-bit (i686-w64-mingw32-g++ / MSYS2 mingw32)
echo           2) Visual Studio Build Tools (x86 Native Tools Command Prompt)
echo.
goto :PRINT_USAGE_ERR

:PRINT_USAGE_OK
echo Usage: build.bat [mingw ^| msvc]
echo   (no argument)  Auto-detect 32-bit MinGW-w64 or MSVC toolchain
echo   mingw          Build with 32-bit MinGW-w64 (i686-w64-mingw32-g++ / g++)
echo   msvc           Build with 32-bit MSVC (cl.exe / rc.exe)
goto :EXIT_OK

:PRINT_USAGE_ERR
echo Usage: build.bat [mingw ^| msvc]
goto :EXIT_FAIL

:PREPARE_MINGW
if not exist "%LAUNCHER_OBJ_DIR%" mkdir "%LAUNCHER_OBJ_DIR%"
if not exist "%GUARD_OBJ_DIR%" mkdir "%GUARD_OBJ_DIR%"
goto :BUILD_MINGW

:PREPARE_MSVC
if not exist "%LAUNCHER_OBJ_DIR%" mkdir "%LAUNCHER_OBJ_DIR%"
if not exist "%GUARD_OBJ_DIR%" mkdir "%GUARD_OBJ_DIR%"
goto :BUILD_MSVC

:BUILD_MINGW
set "CXX="
set "WINDRES="

where i686-w64-mingw32-g++ >nul 2>&1
if %ERRORLEVEL%==0 (
    set "CXX=i686-w64-mingw32-g++"
    set "WINDRES=i686-w64-mingw32-windres"
) else (
    where g++ >nul 2>&1
    if !ERRORLEVEL!==0 (
        set "CXX=g++"
        set "WINDRES=windres"
    )
)

if "%CXX%"=="" (
    echo [ERROR] MinGW-w64 g++ not found in PATH.
    goto :EXIT_FAIL
)

set "MINGW_TARGET="
for /f "usebackq tokens=*" %%M in (`%CXX% -dumpmachine 2^>nul`) do set "MINGW_TARGET=%%M"
set "MINGW_ARCH_OK=0"
if /I "!MINGW_TARGET:~0,5!"=="i686-" set "MINGW_ARCH_OK=1"
if /I "!MINGW_TARGET:~0,5!"=="i386-" set "MINGW_ARCH_OK=1"
if "!MINGW_ARCH_OK!"=="0" (
    echo [ERROR] Detected MinGW target "!MINGW_TARGET!" is not 32-bit x86 ^(expected i686-* or i386-*^).
    echo         Clean4399Launcher requires a 32-bit PE build to host 32-bit Flash ActiveX.
    echo         Please use i686-w64-mingw32-g++ or MSYS2 MINGW32 shell.
    goto :EXIT_FAIL
)

echo [INFO] Using MinGW-w64 32-bit toolchain: %CXX% / %WINDRES% (%MINGW_TARGET%)
echo.

echo [1/6] Compiling Launcher resources (src\app.rc)...
%WINDRES% -I src --codepage=65001 -O coff src\app.rc -o "%LAUNCHER_OBJ_DIR%\app.res.o"
if errorlevel 1 (
    echo [ERROR] Launcher resource compilation failed.
    goto :EXIT_FAIL
)

echo [2/6] Compiling Launcher C++ sources...
set "LAUNCHER_OBJS="
for %%F in (%LAUNCHER_SRCS%) do (
    echo   Compiling %%F...
    %CXX% -std=c++17 -O2 -march=pentium4 -msse2 -mfpmath=sse -flto=auto -ffunction-sections -fdata-sections -Wall -Wextra -DUNICODE -D_UNICODE -municode -mwindows -Isrc -c "%%F" -o "%LAUNCHER_OBJ_DIR%\%%~nF.o"
    if errorlevel 1 (
        echo [ERROR] Failed to compile %%F.
        goto :EXIT_FAIL
    )
    set "LAUNCHER_OBJS=!LAUNCHER_OBJS! "%LAUNCHER_OBJ_DIR%\%%~nF.o""
)

echo [3/6] Linking %LAUNCHER_TARGET% (static runtime, stripped, NO UPX)...
%CXX% %LAUNCHER_OBJS% "%LAUNCHER_OBJ_DIR%\app.res.o" -o "%LAUNCHER_TARGET%" ^
    -static -static-libgcc -static-libstdc++ -mwindows -municode -O2 -flto=auto -s ^
    -Wl,--gc-sections -Wl,--large-address-aware -Wl,--nxcompat -Wl,--dynamicbase -Wl,--enable-reloc-section ^
    -lole32 -loleaut32 -luuid -lcomctl32 -lwinhttp -lwininet -lurlmon -lwinmm ^
    -lcrypt32 -lshell32 -lshlwapi -lgdi32 -luser32 -ladvapi32
if errorlevel 1 (
    echo [ERROR] Linking %LAUNCHER_TARGET% failed.
    goto :EXIT_FAIL
)

echo.
echo [4/6] Compiling SafeLaunchGuard resources (guard\guard.rc)...
%WINDRES% -I guard -I src --codepage=65001 -O coff guard\guard.rc -o "%GUARD_OBJ_DIR%\guard.res.o"
if errorlevel 1 (
    echo [ERROR] SafeLaunchGuard resource compilation failed.
    goto :EXIT_FAIL
)

echo [5/6] Compiling SafeLaunchGuard C++ sources...
set "GUARD_OBJS="
for %%F in (%GUARD_SRCS%) do (
    echo   Compiling %%F...
    %CXX% -std=c++17 -O2 -march=pentium4 -msse2 -mfpmath=sse -flto=auto -ffunction-sections -fdata-sections -Wall -Wextra -DUNICODE -D_UNICODE -municode -mwindows -Iguard -c "%%F" -o "%GUARD_OBJ_DIR%\%%~nF.o"
    if errorlevel 1 (
        echo [ERROR] Failed to compile %%F.
        goto :EXIT_FAIL
    )
    set "GUARD_OBJS=!GUARD_OBJS! "%GUARD_OBJ_DIR%\%%~nF.o""
)

echo [6/6] Linking %GUARD_TARGET% (static runtime, stripped, NO UPX)...
%CXX% %GUARD_OBJS% "%GUARD_OBJ_DIR%\guard.res.o" -o "%GUARD_TARGET%" ^
    -static -static-libgcc -static-libstdc++ -mwindows -municode -O2 -flto=auto -s ^
    -Wl,--gc-sections -Wl,--large-address-aware -Wl,--nxcompat -Wl,--dynamicbase -Wl,--enable-reloc-section ^
    -lwininet -lshell32 -luser32 -ladvapi32
if errorlevel 1 (
    echo [ERROR] Linking %GUARD_TARGET% failed.
    goto :EXIT_FAIL
)

goto :POST_BUILD

:BUILD_MSVC
where cl.exe >nul 2>&1
if errorlevel 1 (
    call :TRY_INIT_MSVC
    if errorlevel 1 (
        echo [ERROR] MSVC cl.exe not found. Please run from "x86 Native Tools Command Prompt for VS".
        goto :EXIT_FAIL
    )
)

cl.exe 2>&1 | findstr /I /C:"x86" >nul
if errorlevel 1 (
    echo [INFO] Active MSVC cl.exe is not targeting 32-bit x86; trying vcvars32.bat...
    call :TRY_INIT_MSVC
    cl.exe 2>&1 | findstr /I /C:"x86" >nul
    if errorlevel 1 (
        echo [ERROR] Active MSVC cl.exe is not targeting 32-bit x86 ^(x64/ARM64 detected^).
        echo         Clean4399Launcher requires a 32-bit PE build to host 32-bit Flash ActiveX.
        echo         Please run from "x86 Native Tools Command Prompt for VS" or call vcvars32.bat.
        goto :EXIT_FAIL
    )
)

echo [INFO] Using MSVC 32-bit x86 toolchain (cl.exe / rc.exe, static CRT /MT)...
echo.

echo [1/4] Compiling Launcher resources (src\app.rc)...
rc.exe /nologo /c65001 /I src /fo "%LAUNCHER_OBJ_DIR%\app.res" src\app.rc
if errorlevel 1 (
    echo [ERROR] Launcher resource compilation failed.
    goto :EXIT_FAIL
)

echo [2/4] Compiling and linking %LAUNCHER_TARGET% (static CRT /MT, NO UPX)...
cl.exe /nologo /std:c++17 /O2 /MT /EHsc /W3 /utf-8 ^
    /DUNICODE /D_UNICODE /I src ^
    /Fo:"%LAUNCHER_OBJ_DIR%\\" /Fe:"%LAUNCHER_TARGET%" ^
    %LAUNCHER_SRCS% "%LAUNCHER_OBJ_DIR%\app.res" ^
    /link /SUBSYSTEM:WINDOWS /MANIFEST:NO /LARGEADDRESSAWARE /NXCOMPAT /DYNAMICBASE /SAFESEH /OPT:REF /OPT:ICF ^
    ole32.lib oleaut32.lib uuid.lib comctl32.lib winhttp.lib wininet.lib urlmon.lib ^
    winmm.lib crypt32.lib shell32.lib shlwapi.lib gdi32.lib user32.lib advapi32.lib
if errorlevel 1 (
    echo [ERROR] MSVC build failed for %LAUNCHER_TARGET%.
    goto :EXIT_FAIL
)

echo.
echo [3/4] Compiling SafeLaunchGuard resources (guard\guard.rc)...
rc.exe /nologo /c65001 /I guard /I src /fo "%GUARD_OBJ_DIR%\guard.res" guard\guard.rc
if errorlevel 1 (
    echo [ERROR] SafeLaunchGuard resource compilation failed.
    goto :EXIT_FAIL
)

echo [4/4] Compiling and linking %GUARD_TARGET% (static CRT /MT, NO UPX)...
cl.exe /nologo /std:c++17 /O2 /MT /EHsc /W3 /utf-8 ^
    /DUNICODE /D_UNICODE /I guard ^
    /Fo:"%GUARD_OBJ_DIR%\\" /Fe:"%GUARD_TARGET%" ^
    %GUARD_SRCS% ^
    "%GUARD_OBJ_DIR%\guard.res" ^
    /link /SUBSYSTEM:WINDOWS /MANIFEST:NO /LARGEADDRESSAWARE /NXCOMPAT /DYNAMICBASE /SAFESEH /OPT:REF /OPT:ICF ^
    wininet.lib shell32.lib user32.lib advapi32.lib
if errorlevel 1 (
    echo [ERROR] MSVC build failed for %GUARD_TARGET%.
    goto :EXIT_FAIL
)

goto :POST_BUILD

:TRY_INIT_MSVC
set "VS_PF=%ProgramFiles(x86)%"
if not defined VS_PF set "VS_PF=%ProgramFiles%"
set "VSWHERE=%VS_PF%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    if defined ProgramFiles set "VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"
)
if not exist "%VSWHERE%" exit /b 1
set "VSINSTALL="
for /f "usebackq tokens=*" %%I in (`""%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath"`) do (
    set "VSINSTALL=%%I"
)
if not defined VSINSTALL exit /b 1
if exist "%VSINSTALL%\VC\Auxiliary\Build\vcvars32.bat" (
    echo [INFO] Initializing Visual Studio x86 build environment...
    set "VSCMD_VER="
    set "VCINSTALLDIR="
    set "VSCMD_ARG_TGT_ARCH="
    set "VSCMD_ARG_HOST_ARCH="
    set "Platform="
    call "%VSINSTALL%\VC\Auxiliary\Build\vcvars32.bat" >nul 2>&1
    where cl.exe >nul 2>&1
    exit /b !ERRORLEVEL!
)
exit /b 1

:POST_BUILD
echo.
echo [SUCCESS] Built %LAUNCHER_TARGET% and %GUARD_TARGET% successfully!
echo.

if not exist "tools\verify_clean_pe.py" (
    echo [INFO] tools\verify_clean_pe.py not found; skipping automated PE audit.
    goto :EXIT_OK
)

set "PY_CMD="
set "PY_FALLBACK="
set "PY_HAS_PEFILE=0"
for %%P in ("py -3" "python" "python3") do (
    if not defined PY_CMD (
        %%~P -c "import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)" >nul 2>&1
        if !ERRORLEVEL!==0 (
            if not defined PY_FALLBACK set "PY_FALLBACK=%%~P"
            %%~P -c "import pefile" >nul 2>&1
            if !ERRORLEVEL!==0 (
                set "PY_CMD=%%~P"
                set "PY_HAS_PEFILE=1"
            )
        )
    )
)
if not defined PY_CMD if defined PY_FALLBACK set "PY_CMD=%PY_FALLBACK%"
if not defined PY_CMD (
    echo [INFO] Python 3.7+ not found or unavailable in PATH; skipping automated PE audit.
    goto :EXIT_OK
)

echo [AUDIT] Verifying source/manifest version consistency (%EXPECTED_VERSION%) using %PY_CMD%...
%PY_CMD% -c "import os, re, sys; v = sys.argv[1]; v3 = '.'.join(v.split('.')[:3]); checks = [('src/common.h', r'APP_VERSION\s*=\s*L\x22([^\x22]+)\x22', v3), ('guard/guard_common.h', r'GUARD_VERSION\s*=\s*L\x22([^\x22]+)\x22', v), ('src/app.manifest', r'<assemblyIdentity\b[^>]*\bversion=\x22([^\x22]+)\x22', v), ('guard/guard.manifest', r'<assemblyIdentity\b[^>]*\bversion=\x22([^\x22]+)\x22', v), ('data/flash/\u628aFlash.ocx\u653e\u8fd9\u91cc.txt', r'Clean4399Launcher\s+v([0-9]+\.[0-9]+\.[0-9]+)', v3)] + ([('Makefile', r'(?m)^\s*APP_VERSION\s*(?:\?|:)?=\s*([^\s#]+)', v)] if os.path.isfile('Makefile') else []); errs = [p + ': got ' + repr(m.group(1) if m else None) + ', expected ' + repr(e) for p, pat, e in checks for m in [re.search(pat, open(p, encoding='utf-8').read())] if not (m and m.group(1) == e)]; errs and sys.exit('[AUDIT] Version mismatch:\n  ' + '\n  '.join(errs))" "%EXPECTED_VERSION%"
if errorlevel 1 (
    echo [ERROR] Source/manifest version consistency check FAILED.
    goto :EXIT_FAIL
)

echo [AUDIT] Running tools\verify_clean_pe.py using %PY_CMD%...
%PY_CMD% tools\verify_clean_pe.py --expect-version "%EXPECTED_VERSION%" "%LAUNCHER_TARGET%" "%GUARD_TARGET%"
set "AUDIT_RC=%ERRORLEVEL%"
if "%AUDIT_RC%"=="2" (
    if "%PY_HAS_PEFILE%"=="1" (
        echo [WARN] PE audit could not run ^(exit code 2: PE file read/parse or environment error^). Please inspect the output above.
    ) else (
        echo [WARN] PE audit could not run ^(exit code 2: missing 'pefile' package or environment error^). Install with: %PY_CMD% -m pip install pefile
    )
    set "FINAL_RC=2"
    goto :EXIT_WITH_RC
)
if not "%AUDIT_RC%"=="0" (
    echo [ERROR] PE purity audit FAILED ^(exit code %AUDIT_RC%^). Please inspect the report above.
    set "FINAL_RC=%AUDIT_RC%"
    goto :EXIT_WITH_RC
)
goto :EXIT_OK

:EXIT_OK
endlocal
endlocal
exit /b 0

:EXIT_FAIL
endlocal
endlocal
exit /b 1

:EXIT_WITH_RC
if not defined FINAL_RC set "FINAL_RC=1"
endlocal & endlocal & exit /b %FINAL_RC%
