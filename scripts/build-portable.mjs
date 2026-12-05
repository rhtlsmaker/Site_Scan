import { execFileSync } from 'node:child_process';
import { copyFileSync, cpSync, existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(rootDir, 'release', 'SiteScan-Portable');
const runtimeDir = join(outDir, 'runtime');
const appDir = join(outDir, 'app');
const webDir = join(outDir, 'web');

console.log('[1/4] Building web UI (vite build)...');
execFileSync(process.platform === 'win32' ? 'cmd.exe' : 'npm', process.platform === 'win32' ? ['/c', 'npm', 'run', 'build:web'] : ['run', 'build:web'], {
  cwd: rootDir,
  stdio: 'inherit',
});

console.log('[2/4] Preparing portable output directory...');
rmSync(outDir, { recursive: true, force: true });
mkdirSync(runtimeDir, { recursive: true });
mkdirSync(appDir, { recursive: true });

console.log('[3/4] Bundling backend into a single file (no node_modules needed)...');
await build({
  entryPoints: [join(rootDir, 'src', 'app', 'cli.ts')],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  outfile: join(appDir, 'sitescan.mjs'),
  banner: {
    js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);",
  },
  external: ['node:*'],
  minify: true,
});

console.log('[4/4] Copying signed official node.exe, web assets, and launcher...');
const nodeBinName = process.platform === 'win32' ? 'node.exe' : 'node';
copyFileSync(process.execPath, join(runtimeDir, nodeBinName));
cpSync(join(rootDir, 'dist', 'web'), webDir, { recursive: true });
if (existsSync(join(rootDir, 'monitors.example.json'))) {
  copyFileSync(join(rootDir, 'monitors.example.json'), join(outDir, 'monitors.example.json'));
}

const portableBat = `@echo off
cd /d "%~dp0"
echo Starting SiteScan Studio Portable...
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \\"Name='node.exe'\\" | Where-Object { $_.CommandLine -like '*sitescan.mjs*ui*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
"%~dp0runtime\\node.exe" "%~dp0app\\sitescan.mjs" ui --open --static-dir "%~dp0web" --db "%~dp0site-scan.db" --monitors-file "%~dp0monitors.json"
pause
`;
writeFileSync(join(outDir, 'SiteScan.bat'), portableBat.replace(/\r?\n/g, '\r\n'), 'ascii');

const portableReadme = `SiteScan Studio 포터블 패키지 (무설치 · 무다운로드)
=====================================================

1. 실행 방법
   - 이 폴더 전체를 회사 PC 등 원하는 위치에 복사한 뒤
     SiteScan.bat 파일을 더블클릭하세요.
   - Node.js 설치, npm install, 외부 파일 다운로드가 전혀 필요 없습니다.
   - runtime\\node.exe는 OpenJS 공식 디지털 서명 원본이므로
     미서명 .exe와 달리 백신/방화벽 오탐 없이 실행됩니다.

2. 사이트 미리 등록하기 (monitors.json 설정)
   - monitors.example.json을 monitors.json으로 복사한 뒤
     메모장에서 모니터링할 URL 목록을 적어두면 실행 시 자동 등록됩니다.
   - 지원 필드:
     * name (필수)              : 화면에 표시될 사이트 이름 (1~160자)
     * url (필수)               : 점검 대상 URL (http:// 또는 https:// 포함)
     * intervalSec (선택, 기본5) : 점검 주기(초, 1~86400)
     * timeoutMs (선택, 기본5000): 응답 제한시간(ms, 100~120000)
     * allowPrivateHosts (선택)  : 사내망/사설 IP 허용 여부 (true/false, 기본 false)
     * expectedKeyword (선택)    : HTML 본문에 꼭 있어야 할 단어 (없으면 장애 판정)
     * paused (선택)             : 일시정지 상태로 시작 여부 (true/false, 기본 false)
   - 웹 화면에서 추가/수정한 사이트도 monitors.json과 site-scan.db에 자동 저장됩니다.

3. 종료 방법
   - 브라우저만 닫으면 백그라운드 모니터링과 DB 로그 수집이 계속 유지됩니다.
   - 완전히 종료하려면 함께 열린 SiteScan.bat 콘솔 창을 닫거나 Ctrl+C를 누르세요.
`;
writeFileSync(join(outDir, 'README.txt'), portableReadme.replace(/\r?\n/g, '\r\n'), 'utf8');

console.log(`Portable bundle ready at: ${outDir}`);
