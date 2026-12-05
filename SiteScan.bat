@echo off
chcp 65001 >nul
cd /d "%~dp0"

where node >nul 2>&1
if errorlevel 1 (
  echo [오류] Node.js가 설치되어 있지 않습니다.
  echo 공식 Node.js (v22.5 이상, 권장 v24/v26 LTS)를 설치한 뒤 다시 실행해 주세요.
  echo 다운로드: https://nodejs.org/
  echo 또는 PowerShell에서: winget install OpenJS.NodeJS.LTS
  pause
  exit /b 1
)

node -e "const [maj,min]=process.versions.node.split('.').map(Number); if (maj < 22 || (maj === 22 && min < 5)) process.exit(1);"
if errorlevel 1 (
  echo [오류] Node.js 버전이 너무 낮습니다. (현재:
  node -v
  echo 내장 SQLite 지원을 위해 Node.js 22.5 이상을 설치해 주세요: https://nodejs.org/
  pause
  exit /b 1
)

if not exist "node_modules" (
  echo [1/2] 최초 실행 감지 - 패키지 설치 중 (npm install)...
  call npm install
  if errorlevel 1 (
    echo [오류] npm install에 실패했습니다. 네트워크 연결을 확인해 주세요.
    pause
    exit /b 1
  )
)

if not exist "dist\app\cli.js" (
  echo [2/2] 최초 빌드 실행 중 (npm run build:all)...
  call npm run build:all
  if errorlevel 1 (
    echo [오류] 빌드에 실패했습니다.
    pause
    exit /b 1
  )
) else if not exist "dist\web\index.html" (
  echo [2/2] 웹 화면 빌드 실행 중 (npm run build:web)...
  call npm run build:web
  if errorlevel 1 (
    echo [오류] 웹 빌드에 실패했습니다.
    pause
    exit /b 1
  )
)

echo SiteScan Studio 실행 중...
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | Where-Object { $_.CommandLine -like '*dist*cli.js*ui*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
node dist\app\cli.js ui --open
pause
