@echo off
setlocal
set ROOT=%~dp0..
set ENGINE=%ROOT%\engine\CuEngine\bin\Release\net9.0-windows\CuEngine.exe
set WATCHDOG=%ROOT%\engine\CuWatchdog\bin\Release\net9.0-windows\CuWatchdog.exe
if not exist "%ENGINE%" (
    echo [CuDaemon] Building CuEngine Release...
    dotnet build "%ROOT%\engine\CuEngine\CuEngine.csproj" -c Release --nologo
)
if not exist "%WATCHDOG%" (
    echo [CuDaemon] Building CuWatchdog Release...
    dotnet build "%ROOT%\engine\CuWatchdog\CuWatchdog.csproj" -c Release --nologo
)
echo [CuWatchdog] Starting supervised Local-First Computer Use Daemon on desktop...
echo [CuWatchdog] Emergency Stop Triggers (One-Way Latch):
echo   1. Hotkeys: Win+Alt+K  OR  Ctrl+Alt+Pause
echo   2. Hardware Panic: Move mouse to top-left (0,0) for 350ms  OR  3x Esc within 600ms
echo   3. Heartbeat Hang Watchdog: automatic kill if CuEngine stalls ^> 5s
echo [CuWatchdog] To resume after emergency stop: cu resume --reset-kill
"%WATCHDOG%" --engine "%ENGINE%" --state-dir "%ROOT%\.cu_state"
