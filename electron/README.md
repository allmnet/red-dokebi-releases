# Red Dokebi — Electron + TypeScript GUI

Orca-style 3-panel UI. **GUI is Electron + TypeScript; safety + GGUF inference stay in
the C++ core** (`red-dokebi-cli`, see `../cpp-native`).

앞서 "순수 Win32 + Direct2D / webview 금지"로 정한 것을 사용자 지시로 전환:
**GUI만 Electron + TS, 안전·추론 C++ 코어는 유지.** (`Election` = `Electron` 오타로 해석.)
C++ Win32 + Direct2D 앱(`red-dokebi`)은 삭제하지 않고 그대로 빌드된다.

## Build & run

```powershell
# C++ core first (repo root)
cmake -S .. -B ../build -G "Visual Studio 17 2022" -A x64 -DRED_DOKEBI_WITH_LLAMACPP=ON
cmake --build ../build --config Release

npm install
npm run build     # tsc -p tsconfig.json (CJS main+preload) + tsc -p tsconfig.renderer.json (classic renderer)
npm test          # browser scope/redaction/dry-run unit tests
npx electron .    # or npm start   (use `--no-sandbox` only in throwaway VMs)
```

Node 24+ / npm 11+. Electron binary is downloaded by `npm install` (network required once).

## Layout

```text
electron/
├─ index.html            CSP; loads dist/renderer.js (classic script, NOT a module)
├─ styles.css            orca-style; dark/light via [data-theme]; CSS vars; grid 3-panel
├─ src/main.ts           secure BrowserWindow; spawn red-dokebi-cli; IPC; HF download; cancel
├─ src/preload.ts        contextBridge -> window.redDokebi (minimal typed API)
├─ src/renderer.ts       DOM-only UI; textContent (no HTML injection); NOT a module (module=none)
├─ src/shared.ts         types for main/preload
├─ src/renderer-env.d.ts global ambient types for renderer (Rd*, Window.redDokebi)
├─ tsconfig.json         main+preload+shared, module=commonjs
└─ tsconfig.renderer.json renderer, module=none
```

## 3-panel UI

- **Left rail**: logo + 스캔 / 모델 / 보고서 / 설정.
- **Center**: top bar (title, pills 대기 중/실행 중 + 비파괴·GET only, theme, 실행/중지) +
  스캔 설정 (시나리오 드롭다운, 대상 URL, 허용 범위, GGUF 모델+찾아보기, authorized 체크) + 실행 로그.
  모델 페이지: GGUF 열기 + 정보 + 로컬 GGUF + **HF 검색 → 파일 크기 확인 후 다운로드**.
  보고서 페이지: 마지막 리포트 + findings + 폴더 열기. 설정: 테마 + 안전 정책.
- **Right AGENTS**: `+` 추가, 카드 선택, `⋯` 메뉴 → **에이전트 삭제**, 선택된 에이전트로 실행.
- **Splitter**: 우측 패널 240–460px 드래그.

## Safety (Electron does not weaken anything)

C++ `red-dokebi-cli` re-checks everything regardless of UI:
`Policy.check_authorization` (authorized), `Policy.check_tool_call("safe_probe")`,
`ScopeGuard.check_target`, `Scenario.validate`, **GET-only** `SafeProbe`, no payloads,
no state changes, no bruteforce, no exfiltration, `mask_secrets`, **GGUF-only** (`.gguf`,
in-process llama.cpp, **no API mode**), downloaded weights not executed, final-URL
scope re-check in C++. authorized 체크 해제 → C++가 차단. Out-of-scope → 차단.

Electron hardening: `contextIsolation`, `sandbox`, `nodeIntegration:false`, no remote
load, CSP (`default-src 'none'`, `connect-src 'none'`), `will-navigate`/`window.open`
blocked, `webview` blocked, all permissions denied, no inline scripts/HTML injection.

## Authorized browser worker

The Rust agent registry can request `browser.navigate`, `browser.screenshot`,
`browser.click`, or `browser.fill` through the worker's NDJSON `browser` command.
Electron starts a separate Playwright-controlled Electron window with a persistent,
target-specific `browser-profiles` directory, so authenticated cookies and storage
survive worker restarts. Every navigation and subrequest is host-scope checked and
cross-scope requests are aborted. Actions are time/rate bounded and return a
sanitized HAR-style request/response log. Request bodies, cookies, authorization
headers, password values, and sensitive query values are never returned.

Browser reads require `authorized: true`, explicit scope, and `browser-read`.
Clicks and fills additionally require `controlled-validation` (or
`intrusive-lab`), `lab_authorized: true`, and `browser-interact`. Passing
`dry_run: true` returns a non-executing plan and consumes no browser side effect.
The helper executable, entrypoint, and profile location are trusted host
environment values supplied by Electron, never model-controlled paths.

**Cancel**: 중지 → kill child; cooperative `Cancellation` checked between llama.cpp calls;
no partial report written on cancel.

## Env

`RED_DOKEBI_CLI` (path to red-dokebi-cli.exe), `RED_DOKEBI_SCENARIOS`, `HF_TOKEN`,
`RD_VERIFY=1` (+ `RD_VERIFY_SCAN=1`, `RD_TEST_*`) — verification hooks. `RD_TEST_*` never
bypass safety; scan still runs full C++ preflight + scope checks.

## Packaging (NOT npm for end users)

You **develop** with npm, but the **end user should not `npm install`.** `npm run package`
(alias `dist`) = `npm run build` + `node scripts/package.mjs`. The **minimal, dependency-free
packager** (no `electron-builder`/`electron-forge` → no extra advisories, `npm audit`
stays **0**) produces a **portable Windows folder**:

```text
electron/release/win-unpacked/
├─ Red Dokebi.exe           (renamed electron.exe; keep electron.dll/locales/...)
├─ resources/
│  ├─ app/                  package.json + index.html + styles.css + dist/   (no ASAR)
│  ├─ bin/red-dokebi-cli.exe  C++ core (static llama.cpp; shipped, NOT inside app/asar)
│  └─ scenarios.xml
└─ models/  reports/        (dev placeholders; see below)
```

**End user runs `Red Dokebi.exe`. No Node, no npm, no C++ build, no `npm install`, no admin.**
Requires `npm run build` first and `red-dokebi-cli.exe` built (`cmake --build ../build --config Release`);
C++ `red-dokebi-cli.exe` must already exist. `RED_DOKEBI_CLI`/`RED_DOKEBI_SCENARIOS` still override.

**Writable outputs**: dev → repo `models/`·`reports/`; **packaged → `app.getPath('userData')`
(`%APPDATA%/<name>/models`,`.../reports`)**, NOT the (possibly read-only) install dir; created on launch.
C++ `--report-dir` gets an absolute writable path; `mask_secrets`. **C++ `resources/` is read-only.**

**Safety unchanged**: packaged still `contextIsolation/sandbox/no-nodeIntegration/CSP/no-remote`,
**C++ `red-dokebi-cli` re-enforces authorized in-scope GET-only non-destructive GGUF-only no-API**,
no partial report on cancel/failure, downloaded weights not executed.

### Honest scope
This produces a **portable app folder**, NOT a signed **NSIS/MSI installer**, NOT **ASAR**, NOT
**auto-update**, NOT **code signing**. Those need `electron-builder`/`electron-forge` (+ review
`npm audit`, signing certs, ASAR-integrity) or a manual installer script. The pure-native C++
`red-dokebi.exe` (`../cpp-native`, **no npm/Node/Electron at all**) is also a **single binary**
alternative. Hard-line safety is in C++ either way.

The renderer is intentionally a classic (non-module) script (`tsc module=none`) because
Chromium `file://` + CSP blocks ES-module renderer scripts; main/preload are CommonJS.

## Sessions and CI output

The Reports view shows persisted run history (newest first), candidate/verified counts,
status, checkpoint path, and a Resume action. It uses the existing `listRunSessions` and
`resumeRun` preload contract; no direct filesystem access is exposed to the renderer.

The Rust worker accepts `--output-format json|text|sarif`, `--fail-on-stage
candidate|verified|all`, `--fail-on-severity`, and `--fail-on-confidence`. JSON remains
the Electron/default protocol. CLI gate matches set process exit code `1`; ordinary success
is `0` and worker/policy/runtime failure is `2`.
