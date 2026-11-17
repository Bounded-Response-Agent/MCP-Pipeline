@echo off
if exist "%~dp0dist\Bounded Response Agent\Bounded Response Agent.exe" (
    start "" "%~dp0dist\Bounded Response Agent\Bounded Response Agent.exe"
) else if exist "%~dp0.venv\Scripts\pythonw.exe" (
    start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0desktop_entry.py"
) else (
    start "" pyw -3 "%~dp0desktop_entry.py"
)
