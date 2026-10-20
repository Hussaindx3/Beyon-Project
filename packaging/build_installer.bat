@echo off
rem Build the installer build\installer\RAN-Guard-Setup-(version).exe with Inno Setup (version 7 or 6).
rem Builds RAN Guard.exe first, so the installer always holds the latest code.
cd /d "%~dp0.."
call packaging\build_exe.bat || exit /b 1
set ISCC=
for %%V in (6 7) do (
  if exist "%ProgramFiles(x86)%\Inno Setup %%V\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup %%V\ISCC.exe"
  if exist "%ProgramFiles%\Inno Setup %%V\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup %%V\ISCC.exe"
  if exist "%LOCALAPPDATA%\Programs\Inno Setup %%V\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup %%V\ISCC.exe"
)
if not defined ISCC (echo Inno Setup not found. Install it from jrsoftware.org/isdl.php & exit /b 1)
echo Using %ISCC%
"%ISCC%" packaging\ran_guard.iss || (echo INSTALLER BUILD FAILED & exit /b 1)
echo.
echo Installer: %CD%\build\installer (the newest RAN-Guard-Setup-*.exe; version in packaging\ran_guard.iss)
