@echo off
rem Build RAN Guard.exe from backend\guard. Run it from anywhere: it moves to the project folder first.
rem Result: build\dist\RAN Guard\RAN Guard.exe (one folder, no Python needed on the target computer).
cd /d "%~dp0.."
set ROOT=%CD%
.venv\Scripts\python -m PyInstaller --noconfirm --clean --windowed --name "RAN Guard" ^
  --icon "%ROOT%\backend\guard\ran_guard.ico" ^
  --add-data "%ROOT%\backend\guard\ran_guard.ico;." ^
  --add-data "%ROOT%\backend\guard\rules;rules" --hidden-import yara ^
  --add-data "%ROOT%\backend\quality\link_blocklist.txt;quality" ^
  --version-file "%ROOT%\packaging\version_info.txt" ^
  --paths "%ROOT%\backend" --collect-submodules oletools --collect-data oletools ^
  --distpath "%ROOT%\build\dist" --workpath "%ROOT%\build\work" --specpath "%ROOT%\build" ^
  "%ROOT%\backend\guard\app.py"
if errorlevel 1 (echo BUILD FAILED & exit /b 1)
echo.
echo Built: %ROOT%\build\dist\RAN Guard\RAN Guard.exe
