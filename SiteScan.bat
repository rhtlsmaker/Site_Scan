@echo off
cd /d "%~dp0"

where node >nul 2>&1
if errorlevel 1 goto :no_node

node -e "const [a,b]=process.versions.node.split('.').map(Number); if(a<22||(a===22&&b<5)) process.exit(1);"
if errorlevel 1 goto :old_node

if not exist "node_modules" goto :do_install
goto :check_build

:do_install
echo [1/2] Installing packages (npm install)...
call npm install
if errorlevel 1 goto :fail_install

:check_build
if not exist "dist\app\cli.js" goto :do_build
if not exist "dist\web\index.html" goto :do_build
goto :start_ui

:do_build
echo [2/2] Building SiteScan (npm run build:all)...
call npm run build:all
if errorlevel 1 goto :fail_build

:start_ui
echo Starting SiteScan Studio...
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | Where-Object { $_.CommandLine -like '*dist*cli.js*ui*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
node dist\app\cli.js ui --open
pause
exit /b 0

:no_node
echo [ERROR] Node.js is not installed.
echo Install Node.js v22.5+ from https://nodejs.org/
echo Or run in PowerShell: winget install OpenJS.NodeJS.LTS
pause
exit /b 1

:old_node
echo [ERROR] Node.js v22.5 or newer is required for built-in SQLite.
node -v
echo Download from https://nodejs.org/
pause
exit /b 1

:fail_install
echo [ERROR] npm install failed. Check network access.
pause
exit /b 1

:fail_build
echo [ERROR] Build failed.
pause
exit /b 1
