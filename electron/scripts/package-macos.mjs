import { cpSync, copyFileSync, existsSync, mkdirSync, renameSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.platform !== 'darwin') {
    console.error('package-macos.mjs must run on macOS to copy the correct Electron runtime.');
    process.exit(1);
}

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const repo = resolve(root, '..');
const electronDist = join(root, 'node_modules', 'electron', 'dist');
const sourceApp = join(electronDist, 'Electron.app');
const output = join(root, 'release', 'macos');
const app = join(output, 'Red Dokebi.app');
const cliCandidates = [
    join(repo, 'rust-core', 'target', 'release', 'red-dokebi-core'),
];
const cli = cliCandidates.find(existsSync);
const llamaServer = join(repo, 'build-llama-server', 'bin', 'llama-server');

for (const required of [join(root, 'dist', 'main.js'), join(root, 'dist', 'preload.js'), join(root, 'dist', 'renderer.js'), sourceApp, cli, llamaServer]) {
    if (!required || !existsSync(required)) {
        console.error(`MISSING ${required || 'C++ worker'}`);
        process.exit(1);
    }
}

rmSync(output, { recursive: true, force: true });
mkdirSync(output, { recursive: true });
cpSync(sourceApp, app, { recursive: true });
const resources = join(app, 'Contents', 'Resources');
const appPayload = join(resources, 'app');
mkdirSync(appPayload, { recursive: true });
for (const file of ['package.json', 'index.html', 'workflow.html', 'agent.html', 'styles.css', 'README.md']) {
    const source = join(root, file);
    if (existsSync(source)) copyFileSync(source, join(appPayload, file));
}
cpSync(join(root, 'dist'), join(appPayload, 'dist'), { recursive: true });
cpSync(
    join(root, 'node_modules', 'playwright-core'),
    join(appPayload, 'node_modules', 'playwright-core'),
    { recursive: true },
);
mkdirSync(join(resources, 'bin'), { recursive: true });
copyFileSync(cli, join(resources, 'bin', 'red-dokebi-core'));
copyFileSync(llamaServer, join(resources, 'bin', 'llama-server'));
execFileSync('chmod', ['+x', join(resources, 'bin', 'red-dokebi-core'), join(resources, 'bin', 'llama-server')]);
const scenarios = join(repo, 'scenarios.xml');
if (existsSync(scenarios)) copyFileSync(scenarios, join(resources, 'scenarios.xml'));
const contents = join(app, 'Contents');
const executable = join(contents, 'MacOS', 'Electron');
renameSync(executable, join(contents, 'MacOS', 'Red Dokebi'));
execFileSync('plutil', ['-replace', 'CFBundleExecutable', '-string', 'Red Dokebi', join(contents, 'Info.plist')]);
execFileSync('plutil', ['-replace', 'CFBundleName', '-string', 'Red Dokebi', join(contents, 'Info.plist')]);
execFileSync('plutil', ['-replace', 'CFBundleDisplayName', '-string', 'Red Dokebi', join(contents, 'Info.plist')]);
execFileSync('plutil', ['-replace', 'CFBundleIdentifier', '-string', 'org.dokebi.red', join(contents, 'Info.plist')]);
console.log(`Packaged ${app}`);
