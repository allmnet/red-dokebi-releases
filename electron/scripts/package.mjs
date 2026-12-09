// Minimal, dependency-free Windows packager for Red Dokebi (no electron-builder).
// Produces a portable, NON-npm app folder you can ship; end users just run the .exe.
// It does NOT create an NSIS/MSI installer, sign, or auto-update (see README "Packaging").
//
// Requires: `npm run build` first; C++ `red-dokebi-cli.exe` built (see ../cpp-native).
// Usage: node scripts/package.mjs

import { cpSync, mkdirSync, rmSync, copyFileSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const root = resolve(__dirname, '..');           // electron/
const repo = resolve(root, '..');                // repo root
const electronDist = join(root, 'node_modules', 'electron', 'dist');

const out = join(root, 'release', 'win-unpacked');
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

function need(p, what) {
    if (!existsSync(p)) {
        console.error(`MISSING ${what}: ${p}`);
        process.exit(1);
    }
}

need(electronDist, 'electron dist (run npm install)');
need(join(root, 'dist', 'main.js'), 'electron build (run npm run build)');
need(join(root, 'dist', 'preload.js'), 'electron build (run npm run build)');
need(join(root, 'dist', 'renderer.js'), 'electron build (run npm run build)');

// 1) copy Electron runtime binaries (electron.exe, electron.dll, dlls, locales, resources/)
cpSync(electronDist, out, { recursive: true });

// rename main executable -> "Red Dokebi.exe" (keep electron.exe too, harmless)
const exeSrc = join(out, 'electron.exe');
if (existsSync(exeSrc)) copyFileSync(exeSrc, join(out, 'Red Dokebi.exe'));

// 2) app payload -> resources/app (unpacked; no ASAR integrity here, see README)
const appDir = join(out, 'resources', 'app');
mkdirSync(appDir, { recursive: true });
for (const f of ['package.json', 'index.html', 'workflow.html', 'agent.html', 'styles.css', 'README.md']) {
    const src = join(root, f);
    if (existsSync(src)) copyFileSync(src, join(appDir, f));
}
cpSync(join(root, 'dist'), join(appDir, 'dist'), { recursive: true });
need(join(root, 'node_modules', 'playwright-core'), 'playwright-core (run npm install)');
cpSync(
    join(root, 'node_modules', 'playwright-core'),
    join(appDir, 'node_modules', 'playwright-core'),
    { recursive: true },
);

// 3) C++ core + scenarios -> resources/ (shipped; NOT inside app; safety stays in C++)
const binDir = join(out, 'resources', 'bin');
mkdirSync(binDir, { recursive: true });
const cliSrc = join(repo, 'rust-core', 'target', 'release', 'red-dokebi-core.exe');
if (existsSync(cliSrc)) {
    copyFileSync(cliSrc, join(binDir, 'red-dokebi-core.exe'));
    console.log('shipped Rust core:', join(binDir, 'red-dokebi-core.exe'));
} else {
    console.warn('WARNING: Rust core not found at', cliSrc, '— app will not find red-dokebi-core.exe');
}
const llamaServerSrc = join(repo, 'build-llama-server', 'bin', 'Release', 'llama-server.exe');
if (existsSync(llamaServerSrc)) {
    copyFileSync(llamaServerSrc, join(binDir, 'llama-server.exe'));
    console.log('shipped local GGUF runtime:', join(binDir, 'llama-server.exe'));
} else {
    console.warn('WARNING: llama-server not found at', llamaServerSrc, '— local GGUF inference will be unavailable');
}
const scenSrc = join(repo, 'scenarios.xml');
if (existsSync(scenSrc)) copyFileSync(scenSrc, join(out, 'resources', 'scenarios.xml'));

// 4) writable dirs for runtime output (models/, reports/)
mkdirSync(join(out, 'models'), { recursive: true });
mkdirSync(join(out, 'reports'), { recursive: true });

console.log('\nPackaged app:', join(out, 'Red Dokebi.exe'));
console.log('Portable folder:', out);
console.log('Run it directly; NO npm/Node needed by the end user.');
