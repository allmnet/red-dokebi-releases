// Electron main process. Secure defaults; renders a local file; never loads remote content.
// All safety + GGUF inference stays in the C++ core (red-dokebi-cli). This process only
// spawns it, forwards JSON, manages a secure BrowserWindow, and (for model *download*)
// fetches GGUF files from Hugging Face over HTTPS. Model weights are never executed by JS.

import { app, BrowserWindow, dialog, ipcMain, safeStorage, session, shell } from 'electron';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';

import type {
    CliInfo,
    HfFileEntry,
    HfModel,
    ModelBinding,
    AgentRuntimeProfile,
    AgentEditorState,
    WorkflowStep,
    WorkflowEditorState,
    RedAuthStatus,
    RedCatalogDetail,
    RedCatalogItem,
    RedInstalledPackage,
    RedManager,
    RedMarketPackage,
    RunSessionMetadata,
    ScanRequest,
    ScanResult,
    SafetyCheckRequest,
    Scenario,
} from './shared';

// ---------------- paths ----------------

const REPO_ROOT = app.isPackaged
    ? path.resolve(process.resourcesPath, '..')
    : path.resolve(__dirname, '..', '..'); // electron/dist -> repo root

const CLI_PATH =
    process.env.RED_DOKEBI_CLI ||
    (app.isPackaged
        ? path.join(process.resourcesPath, 'bin', process.platform === 'win32' ? 'red-dokebi-core.exe' : 'red-dokebi-core')
        : process.platform === 'win32'
            ? path.join(REPO_ROOT, 'rust-core', 'target', 'release', 'red-dokebi-core.exe')
            : path.join(REPO_ROOT, 'rust-core', 'target', 'release', 'red-dokebi-core'));
const LLAMA_SERVER_PATH = process.env.RED_DOKEBI_LLAMA_SERVER ||
    (app.isPackaged
        ? path.join(process.resourcesPath, 'bin', process.platform === 'win32' ? 'llama-server.exe' : 'llama-server')
        : process.platform === 'win32'
            ? path.join(REPO_ROOT, 'build-llama-server', 'bin', 'Release', 'llama-server.exe')
            : path.join(REPO_ROOT, 'build-llama-server', 'bin', 'llama-server'));

const SCENARIOS_FILE = process.env.RED_DOKEBI_SCENARIOS ||
    (app.isPackaged
        ? path.join(process.resourcesPath, 'scenarios.xml')
        : fs.existsSync(path.join(REPO_ROOT, 'scenarios.xml'))
            ? path.join(REPO_ROOT, 'scenarios.xml')
            : path.join(path.dirname(CLI_PATH), 'scenarios.xml'));

// Writable outputs. Dev: repo root. Packaged: per-user app data (app dir may be read-only).
let WRITABLE_ROOT = REPO_ROOT;
let MODELS_DIR = path.join(WRITABLE_ROOT, 'models');
let REPORTS_DIR = path.join(WRITABLE_ROOT, 'reports');
const RED_BASE_URL = (process.env.RED_PUBLIC_URL || 'https://red.dokebi.org').replace(/\/$/, '');
const RED_CLIENT_ID = process.env.RED_DOKEBI_CLIENT_ID || 'red-dokebi-desktop';
let RED_CONFIG_DIR = path.join(WRITABLE_ROOT, '.red-dokebi');
let RED_CREDENTIAL_FILE = path.join(RED_CONFIG_DIR, 'credentials.bin');
let RED_PACKAGES_FILE = path.join(RED_CONFIG_DIR, 'packages.json');
let RED_TELEMETRY_FILE = path.join(RED_CONFIG_DIR, 'telemetry.json');
let MODEL_PROFILES_FILE = path.join(RED_CONFIG_DIR, 'model-profiles.bin');
let AGENT_PROFILES_FILE = path.join(RED_CONFIG_DIR, 'agent-profiles.json');
let SCENARIO_OVERRIDES_FILE = path.join(RED_CONFIG_DIR, 'scenario-overrides.json');
type StoredRunSession = RunSessionMetadata & { request: ScanRequest };

interface RedCredentials {
    accessToken: string;
    refreshToken?: string;
    expiresAt: number;
    scope: string;
    deviceCode?: string;
    userCode?: string;
    pollInterval?: number;
    expiresIn?: number;
    username?: string;
}

type StoredModelProfile = ModelBinding & { apiToken?: string };

function readEncrypted<T>(file: string): T | null {
    try {
        if (!fs.existsSync(file) || !safeStorage.isEncryptionAvailable()) return null;
        return JSON.parse(safeStorage.decryptString(fs.readFileSync(file)).toString()) as T;
    } catch {
        return null;
    }
}

function writeEncrypted<T>(file: string, value: T): boolean {
    try {
        if (!safeStorage.isEncryptionAvailable()) return false;
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, safeStorage.encryptString(JSON.stringify(value)), { mode: 0o600 });
        return true;
    } catch {
        return false;
    }
}

function readInstalledPackages(): RedInstalledPackage[] {
    try {
        const value = JSON.parse(fs.readFileSync(RED_PACKAGES_FILE, 'utf8'));
        return Array.isArray(value) ? value as RedInstalledPackage[] : [];
    } catch {
        return [];
    }
}

function writeInstalledPackages(packages: RedInstalledPackage[]) {
    fs.mkdirSync(RED_CONFIG_DIR, { recursive: true });
    const tmp = RED_PACKAGES_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(packages, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, RED_PACKAGES_FILE);
}

function activeScenariosFile() {
    const merged = path.join(RED_CONFIG_DIR, 'scenarios.xml');
    return fs.existsSync(merged) ? merged : SCENARIOS_FILE;
}

function readModelProfiles(): StoredModelProfile[] {
    return readEncrypted<StoredModelProfile[]>(MODEL_PROFILES_FILE) || [];
}

function writeModelProfiles(profiles: StoredModelProfile[]) {
    if (!writeEncrypted(MODEL_PROFILES_FILE, profiles)) throw new Error('model profile encryption unavailable');
}

function publicModelProfile(profile: StoredModelProfile): ModelBinding {
    const { apiToken, ...safe } = profile;
    return { ...safe, hasToken: Boolean(apiToken) };
}

function telemetryEnabled() {
    try {
        return Boolean((JSON.parse(fs.readFileSync(RED_TELEMETRY_FILE, 'utf8')) as { enabled?: boolean }).enabled);
    } catch {
        return false;
    }
}

function sendScanTelemetry(req: ScanRequest, result: ScanResult, startedAt: number) {
    if (!telemetryEnabled()) return;
    const installed = readInstalledPackages().find((entry) => entry.package.agent?.scenarioIds.includes(req.scenarioId)
        || entry.package.scenarioXml.includes(`id="${req.scenarioId}"`)
        || entry.package.scenarioXml.includes(`id='${req.scenarioId}'`));
    if (!installed) return;
    const outcome = result.ok
        ? ((result.verified_finding_count || 0) > 0 ? 'completed_with_finding' : 'completed_no_finding')
        : result.kind === 'cancelled' ? 'cancelled'
            : /scope|authoriz|policy/i.test(result.error || '') ? 'safety_rejected'
                : /network|fetch|timeout|connect/i.test(result.error || '') ? 'failed_network'
                    : 'failed_runtime';
    void redRequest('/api/red/v1/telemetry/executions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ events: [{
            eventId: randomUUID(),
            itemId: installed.itemId,
            version: installed.version,
            outcome,
            durationMs: Math.max(0, Date.now() - startedAt),
            findingCount: Math.max(0, Number(result.verified_finding_count || 0)),
            modelId: installed.package.model ? `${installed.package.model.repository}:${installed.package.model.revision}:${installed.package.model.file}` : undefined,
            appVersion: app.getVersion(),
            platform: process.platform,
            occurredAt: new Date().toISOString(),
        }] }),
    }).catch(() => undefined);
}

function rebuildInstalledScenarios(packages = readInstalledPackages()) {
    const builtIn = fs.existsSync(SCENARIOS_FILE) ? fs.readFileSync(SCENARIOS_FILE, 'utf8') : '<scenarios></scenarios>';
    const nodes: string[] = builtIn.match(/<scenario(?:\s[\s\S]*?)?>[\s\S]*?<\/scenario>/gi) ?? [];
    for (const entry of packages) {
        const extra = entry.package.scenarioXml.match(/<scenario(?:\s[\s\S]*?)?>[\s\S]*?<\/scenario>/gi) ?? [];
        nodes.push(...extra);
    }
    let overrides: Record<string, Scenario> = {};
    try {
        overrides = JSON.parse(fs.readFileSync(SCENARIO_OVERRIDES_FILE, 'utf8')) as Record<string, Scenario>;
    } catch {
        overrides = {};
    }
    const ids = new Set(Object.keys(overrides));
    const baseWithoutOverrides = nodes.filter((node) => {
        const id = node.match(/\bid\s*=\s*["']([^"']+)["']/i)?.[1];
        return !id || !ids.has(id);
    });
    for (const scenario of Object.values(overrides)) {
        const escapeXml = (value: string) => value
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
        const field = (name: string, value: string) => `<${name}>${escapeXml(value)}</${name}>`;
        baseWithoutOverrides.push(
            `<scenario id="${escapeXml(scenario.id)}" enabled="${scenario.enabled ? 'true' : 'false'}">` +
            field('title', scenario.title) + field('summary', scenario.summary) +
            field('description', scenario.description) + field('category', scenario.category) +
            field('check', scenario.check) + field('interpretation', scenario.interpretation) +
            field('remediation', scenario.remediation) + field('notes', scenario.notes) +
            `<non_destructive>${scenario.non_destructive ? 'true' : 'false'}</non_destructive>` +
            `</scenario>`,
        );
    }
    fs.mkdirSync(RED_CONFIG_DIR, { recursive: true });
    fs.writeFileSync(path.join(RED_CONFIG_DIR, 'scenarios.xml'), `<?xml version="1.0" encoding="UTF-8"?>\n<scenarios>\n${baseWithoutOverrides.join('\n')}\n</scenarios>\n`, 'utf8');
}

function sha256File(file: string) {
    return createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function canonicalJson(value: unknown): string {
    const sort = (entry: unknown): unknown => {
        if (Array.isArray(entry)) return entry.map(sort);
        if (entry && typeof entry === 'object') {
            return Object.fromEntries(Object.entries(entry as Record<string, unknown>)
                .sort(([left], [right]) => left.localeCompare(right))
                .map(([key, child]) => [key, sort(child)]));
        }
        return entry;
    };
    return JSON.stringify(sort(value));
}

async function redRequest(path: string, init: RequestInit = {}, allowRefresh = true): Promise<Response> {
    let credentials = readEncrypted<RedCredentials>(RED_CREDENTIAL_FILE);
    if (!credentials?.accessToken) throw new Error('Red Dokebi 계정 연결이 필요합니다.');
    if (credentials.expiresAt <= Date.now() + 30_000 && credentials.refreshToken) {
        const refreshed = await fetch(`${RED_BASE_URL}/api/red/oauth/token`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
                grant_type: 'refresh_token',
                client_id: RED_CLIENT_ID,
                refresh_token: credentials.refreshToken,
            }),
        });
        const body = await refreshed.json() as Record<string, unknown>;
        if (refreshed.ok && typeof body.access_token === 'string') {
            credentials = {
                accessToken: body.access_token,
                refreshToken: String(body.refresh_token || credentials.refreshToken),
                expiresAt: Date.now() + Number(body.expires_in || 900) * 1000,
                scope: String(body.scope || credentials.scope),
                username: credentials.username,
            };
            writeEncrypted(RED_CREDENTIAL_FILE, credentials);
        } else if (!refreshed.ok) {
            throw new Error(String(body.error_description || '토큰 갱신에 실패했습니다.'));
        }
    }
    const headers = new Headers(init.headers);
    headers.set('Authorization', `Bearer ${credentials.accessToken}`);
    const response = await fetch(`${RED_BASE_URL}${path}`, { ...init, headers });
    if (response.status === 401 && allowRefresh && credentials.refreshToken) {
        credentials = { ...credentials, expiresAt: 0 };
        writeEncrypted(RED_CREDENTIAL_FILE, credentials);
        return redRequest(path, init, false);
    }
    return response;
}

// ---------------- C++ core worker ----------------

interface CliReply {
    ok: boolean;
    kind?: string;
    error?: string;
    [k: string]: unknown;
}

function runCli(args: string[], opts?: { cwd?: string }): Promise<CliReply> {
    return new Promise((resolve) => {
        if (!fs.existsSync(CLI_PATH)) {
            resolve({ ok: false, kind: 'cli_missing', error: `C++ core not found: ${CLI_PATH}` });
            return;
        }
        const child = spawn(CLI_PATH, args, {
            cwd: opts?.cwd ?? REPO_ROOT,
            windowsHide: true,
            env: { ...process.env },
        });
        let out = '';
        let err = '';
        child.stdout.setEncoding('utf8');
        child.stderr.setEncoding('utf8');
        child.stdout.on('data', (d: string) => (out += d));
        child.stderr.on('data', (d: string) => (err += d));
        child.on('error', (e) => resolve({ ok: false, kind: 'spawn', error: e.message }));
        child.on('close', (code) => {
            const line = lastJsonLine(out);
            if (line) {
                resolve(line);
            } else {
                resolve({ ok: false, kind: 'no_json', error: err.trim() || `exit ${code}` });
            }
        });
    });
}

function lastJsonLine(s: string): CliReply | null {
    const lines = s.split(/\r?\n/).filter((l) => l.trim().length > 0);
    for (let i = lines.length - 1; i >= 0; i--) {
        try {
            const v = JSON.parse(lines[i]);
            if (v && typeof v === 'object') return v as CliReply;
        } catch {
            /* skip non-JSON */
        }
    }
    return null;
}

function resolveAgentProfilesForWorker(agents: AgentRuntimeProfile[]) {
    const stored = new Map<string, StoredModelProfile>(readModelProfiles().map((profile) => [profile.id, profile]));
    return agents.map((agent) => ({
        ...agent,
        models: Object.fromEntries(Object.entries(agent.models).map(([role, publicProfile]) => {
            const full: StoredModelProfile = stored.get(publicProfile.id) || publicProfile;
            return [role, {
                kind: full.kind,
                gguf_path: full.ggufPath,
                base_url: full.baseUrl,
                model: full.model,
                api_key: full.apiToken,
                max_context_tokens: full.maxContextTokens,
            }];
        })),
    }));
}

function resolveWorkflowModels(agents: AgentRuntimeProfile[], workflow: WorkflowStep[]) {
    const stored = new Map<string, StoredModelProfile>(readModelProfiles().map((profile) => [profile.id, profile]));
    const primary = agents[0];
    const result: Record<string, unknown> = {};
    for (const role of ['think', 'act', 'verify'] as const) {
        const step = workflow.find((item) => item.role === role);
        const agent = agents.find((item) => item.id === step?.agentId) || primary;
        const publicProfile = agent?.models?.[role] || primary?.models?.[role];
        if (!publicProfile) continue;
        const full: StoredModelProfile = stored.get(publicProfile.id) || publicProfile;
        result[role] = {
            kind: full.kind,
            gguf_path: full.ggufPath,
            base_url: full.baseUrl,
            model: full.model,
            api_key: full.apiToken,
            max_context_tokens: full.maxContextTokens,
        };
    }
    return result;
}

function resolveWorkflowInstructions(agents: AgentRuntimeProfile[], workflow: WorkflowStep[]) {
    return workflow.filter((step) => step.enabled !== false).map((step) => {
        const agent = agents.find((entry) => entry.id === step.agentId);
        return {
            ...step,
            systemPrompt: agent?.systemPrompt?.slice(0, 8_000) || undefined,
            safetyPolicy: agent?.safetyPolicy?.slice(0, 8_000) || undefined,
            instruction: step.instruction?.slice(0, 8_000),
            maxLoops: step.maxLoops || agent?.maxLoops || 1,
            maxRetries: step.maxRetries ?? agent?.maxRetries ?? 0,
        };
    });
}

// ---------------- scan (streamed progress + cancel) ----------------

let activeScan: ChildProcessWithoutNullStreams | null = null;
let win: BrowserWindow | null = null;
let workflowWindow: BrowserWindow | null = null;
let agentEditorWindow: BrowserWindow | null = null;

function runSessionsFile() {
    return path.join(RED_CONFIG_DIR, 'run-sessions.json');
}

function readRunSessions(): StoredRunSession[] {
    try {
        const parsed = JSON.parse(fs.readFileSync(runSessionsFile(), 'utf8'));
        return Array.isArray(parsed) ? parsed as StoredRunSession[] : [];
    } catch {
        return [];
    }
}

function writeRunSessions(sessions: StoredRunSession[]) {
    fs.mkdirSync(RED_CONFIG_DIR, { recursive: true });
    const temporary = `${runSessionsFile()}.tmp`;
    fs.writeFileSync(temporary, JSON.stringify(sessions, null, 2), { mode: 0o600 });
    fs.renameSync(temporary, runSessionsFile());
}

function upsertRunSession(session: StoredRunSession) {
    const sessions = readRunSessions().filter((entry) => entry.runId !== session.runId);
    sessions.push(session);
    writeRunSessions(sessions.slice(-100));
}

function updateRunSession(
    runId: string,
    update: Partial<RunSessionMetadata>,
    result?: ScanResult,
) {
    const existing = readRunSessions().find((entry) => entry.runId === runId);
    if (!existing) return;
    upsertRunSession({
        ...existing,
        ...update,
        updatedAt: new Date().toISOString(),
        checkpointPath: result?.resume?.checkpoint_path || update.checkpointPath || existing.checkpointPath,
        phase: result?.resume?.phase || update.phase || existing.phase,
    });
}

function startScan(req: ScanRequest): { started: boolean; runId?: string; error?: string } {
    if (activeScan) return { started: false, error: 'already running' };
    if (!fs.existsSync(CLI_PATH)) return { started: false, error: `C++ core not found: ${CLI_PATH}` };

    const runId = req.runId || `run-${Date.now()}-${randomUUID().slice(0, 8)}`;
    const reportDir = req.reportDir ?? REPORTS_DIR;
    const args = [
        'scan',
        '--gguf', req.gguf,
        '--target', req.target,
        '--target-category', req.targetCategory ?? 'web',
        '--scope', req.scope ?? '',
        '--scenario-id', req.scenarioId ?? '',
        '--scenarios-file', activeScenariosFile(),
        '--authorized', req.authorized ? 'true' : 'false',
        '--profile', req.executionProfile ?? 'observation',
        '--lab-authorized', req.labAuthorized ? 'true' : 'false',
        '--isolated-lab', req.executionProfile === 'intrusive-lab' ? 'true' : 'false',
        '--agent-id', req.agentId ?? 'agent-1',
        '--max-tokens', String(req.maxTokens ?? 256),
        '--max-loops', String(req.maxLoops ?? 1),
        '--approval-mode', req.approvalMode ?? 'ask',
        '--entry-mode', req.entryMode ?? 'recon',
        '--goal', req.goal ?? '',
        '--language', req.language ?? 'ko',
        '--report-dir', reportDir,
        '--capabilities', (req.capabilities ?? []).join(','),
        '--run-id', runId,
    ];
    if (req.checkpointDir) args.push('--checkpoint-dir', req.checkpointDir);
    if (req.resumeFrom) args.push('--resume-from', req.resumeFrom);
    if (req.outputFormat) args.push('--output-format', req.outputFormat);
    if (req.failOnSeverity) args.push('--fail-on-severity', req.failOnSeverity);
    if (req.failOnConfidence) args.push('--fail-on-confidence', req.failOnConfidence);
    if (req.failOnStage) args.push('--fail-on-stage', req.failOnStage);
    const storedRequest: ScanRequest = { ...req, runId, reportDir };
    const checkpointPath = path.join(
        req.checkpointDir || reportDir,
        `checkpoint-${runId}.json`,
    );
    upsertRunSession({
        runId,
        status: 'running',
        phase: req.resumeFrom ? 'resuming' : 'started',
        target: req.target,
        scenarioId: req.scenarioId,
        reportDir,
        checkpointPath,
        startedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        resumable: true,
        request: storedRequest,
    });

    const resolvedModels = resolveWorkflowModels(req.agents ?? [], req.workflow ?? []);
    const browserProfileKey = createHash('sha256')
        .update(`${req.scope ?? ''}\0${req.target ?? ''}`)
        .digest('hex')
        .slice(0, 24);
    const childEnv = {
        ...process.env,
        RED_DOKEBI_LLAMA_SERVER: LLAMA_SERVER_PATH,
        RED_DOKEBI_WORKFLOW_JSON: JSON.stringify(resolveWorkflowInstructions(req.agents ?? [], req.workflow ?? [])),
        RED_DOKEBI_BROWSER_EXECUTABLE: process.execPath,
        RED_DOKEBI_BROWSER_ENTRY: path.join(__dirname, 'browser-cli.js'),
        RED_DOKEBI_BROWSER_RUNTIME: path.join(__dirname, 'browser-runtime.js'),
        RED_DOKEBI_BROWSER_PROFILE_DIR: path.join(
            RED_CONFIG_DIR,
            'browser-profiles',
            browserProfileKey,
        ),
    } as NodeJS.ProcessEnv;
    if (Object.keys(resolvedModels).length) {
        childEnv.RED_DOKEBI_AGENTS_JSON = JSON.stringify(resolvedModels);
    } else {
        delete childEnv.RED_DOKEBI_AGENTS_JSON;
    }
    if (req.poc) {
        childEnv.RED_DOKEBI_POC_JSON = JSON.stringify(req.poc);
    } else {
        delete childEnv.RED_DOKEBI_POC_JSON;
    }
    const child = spawn(CLI_PATH, args, {
        cwd: REPO_ROOT,
        windowsHide: true,
        env: childEnv,
    });
    const startedAt = Date.now();
    activeScan = child;
    let out = '';
    let errBuf = '';

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d: string) => (out += d));
    child.stderr.on('data', (d: string) => {
        errBuf += d;
        // forward human/diagnostic progress lines to the renderer log
        let idx: number;
        while ((idx = errBuf.indexOf('\n')) >= 0) {
            const line = errBuf.slice(0, idx).replace(/\r$/, '');
            errBuf = errBuf.slice(idx + 1);
            const prefix = 'RED_DOKEBI_EXECUTION ';
            const workflowPrefix = 'RED_DOKEBI_WORKFLOW ';
            if (line.startsWith(prefix)) {
                try {
                    const event = JSON.parse(line.slice(prefix.length));
                    win?.webContents.send('rd:scan:execution', event);
                } catch {
                    win?.webContents.send('rd:scan:progress', line);
                }
            } else if (line.startsWith(workflowPrefix)) {
                try {
                    const event = JSON.parse(line.slice(workflowPrefix.length));
                    win?.webContents.send('rd:workflow:progress', event);
                } catch {
                    win?.webContents.send('rd:scan:progress', line);
                }
            } else if (line.trim()) {
                win?.webContents.send('rd:scan:progress', line);
            }
        }

    });

    let cancelled = false;
    let finished = false;
    child.on('error', (e) => finish({ ok: false, kind: 'spawn', error: e.message }));
    child.on('close', (code) => {
        if (activeScan === child) activeScan = null;
        const line = lastJsonLine(out);
        if (cancelled) {
            finish({ ok: false, kind: 'cancelled', error: 'cancelled' });
        } else if (line) {
            finish(line as ScanResult);
        } else {
            finish({ ok: false, kind: 'no_json', error: `exit ${code}` });
        }
    });

    function finish(result: ScanResult) {
        if (finished) return;
        finished = true;
        const status = result.ok
            ? 'completed'
            : cancelled || result.kind === 'cancelled' ? 'cancelled' : 'failed';
        updateRunSession(runId, {
            status,
            phase: result.ok ? 'completed' : status,
            findingCount: Number(result.finding_count || 0),
            verifiedFindingCount: Number(result.verified_finding_count || 0),
            resumable: status !== 'completed' && fs.existsSync(checkpointPath),
        }, result);
        sendScanTelemetry(req, result, startedAt);
        win?.webContents.send('rd:scan:done', result);
    }

    // expose cancel for this scan
    (child as ChildProcessWithoutNullStreams & { __cancel?: () => void }).__cancel = () => {
        cancelled = true;
    };

    return { started: true, runId };
}

function resumeRun(runId: string): { started: boolean; runId?: string; error?: string } {
    const session = readRunSessions().find((entry) => entry.runId === runId);
    if (!session) return { started: false, error: 'run session not found' };
    if (!session.resumable) return { started: false, error: 'run is not resumable' };
    if (!session.checkpointPath || !fs.existsSync(session.checkpointPath)) {
        return { started: false, error: 'run checkpoint is unavailable' };
    }
    return startScan({ ...session.request, runId, resumeFrom: session.checkpointPath });
}

function cancelScan(): boolean {
    if (!activeScan) return false;
    try {
        (activeScan as ChildProcessWithoutNullStreams & { __cancel?: () => void }).__cancel?.();
        activeScan.kill();
        return true;
    } catch {
        return false;
    }
}

function respondToExecution(id: string, approved: boolean): boolean {
    if (!activeScan || activeScan.stdin.destroyed) return false;
    try {
        activeScan.stdin.write(`${JSON.stringify({ id, approved })}\n`);
        return true;
    } catch {
        return false;
    }
}

// ---------------- Hugging Face GGUF (download only; sizes shown before download) ----------------

const HF_BASE = 'https://huggingface.co';
const activeHfDownloads = new Map<string, AbortController>();

function hfDownloadKey(repo: string, file: string) {
    return `${repo}\u0000${file}`;
}

function hfHeaders(): Record<string, string> {
    const token = process.env.HF_TOKEN || process.env.HUGGING_FACE_HUB_TOKEN || '';
    return token ? { Authorization: `Bearer ${token}` } : {};
}

async function hfSearch(query: string): Promise<{ ok: boolean; error?: string; models: HfModel[] }> {
    try {
        const url = `${HF_BASE}/api/models?search=${encodeURIComponent(query)}&filter=gguf&limit=25&full=true`;
        const res = await fetch(url, { headers: hfHeaders() });
        if (!res.ok) return { ok: false, error: `HF ${res.status}`, models: [] };
        const data = (await res.json()) as Array<Record<string, unknown>>;
        const models: HfModel[] = data.map((m) => ({
            id: String(m['id'] ?? m['modelId'] ?? ''),
            author: m['author'] ? String(m['author']) : undefined,
            downloads: typeof m['downloads'] === 'number' ? (m['downloads'] as number) : undefined,
            likes: typeof m['likes'] === 'number' ? (m['likes'] as number) : undefined,
            createdAt: typeof m['createdAt'] === 'string' ? m['createdAt'] : undefined,
            lastModified: typeof m['lastModified'] === 'string' ? m['lastModified'] : undefined,
        }));
        return { ok: true, models };
    } catch (e) {
        return { ok: false, error: String(e), models: [] };
    }
}

async function hfTree(repo: string): Promise<{ ok: boolean; error?: string; repo: string; entries: HfFileEntry[] }> {
    try {
        const url = `${HF_BASE}/api/models/${repo}/tree/main?recursive=1`;
        const res = await fetch(url, { headers: hfHeaders() });
        if (!res.ok) return { ok: false, error: `HF ${res.status}`, repo, entries: [] };
        const data = (await res.json()) as Array<Record<string, unknown>>;
        const entries: HfFileEntry[] = data.map((e) => {
            const p = String(e['path'] ?? '');
            const type = e['type'] === 'directory' ? 'directory' : 'file';
            const size = typeof e['size'] === 'number' ? (e['size'] as number) : undefined;
            return { type, path: p, size, isGguf: p.toLowerCase().endsWith('.gguf') };
        });
        return { ok: true, repo, entries };
    } catch (e) {
        return { ok: false, error: String(e), repo, entries: [] };
    }
}

function safeJoin(base: string, rel: string): string | null {
    const dest = path.resolve(base, rel);
    const baseResolved = path.resolve(base);
    if (dest !== baseResolved && !dest.startsWith(baseResolved + path.sep)) return null; // no traversal
    return dest;
}

async function hfDownload(repo: string, file: string, sizeBytes?: number, revision = 'main', sha256?: string): Promise<{ ok: boolean; error?: string; path?: string; bytes?: number }> {
    const downloadKey = hfDownloadKey(repo, file);
    let tmp = '';
    try {
        if (activeHfDownloads.has(downloadKey)) return { ok: false, error: 'download already in progress' };
        if (!file.toLowerCase().endsWith('.gguf')) return { ok: false, error: 'only .gguf downloads allowed' };
        if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._/-]+$/.test(repo)) return { ok: false, error: 'invalid HF repository' };
        const safeRevision = revision.replace(/[^A-Za-z0-9._/-]/g, '');
        if (!safeRevision || safeRevision.includes('..')) return { ok: false, error: 'invalid HF revision' };
        const ownerRepo = `${repo}__${safeRevision}`.replace(/\//g, '__');
        const destDir = path.join(MODELS_DIR, ownerRepo);
        const dest = safeJoin(destDir, path.basename(file));
        if (!dest) return { ok: false, error: 'unsafe destination' };
        fs.mkdirSync(destDir, { recursive: true });

        const url = `${HF_BASE}/${repo}/resolve/${encodeURIComponent(safeRevision)}/${file.split('/').map(encodeURIComponent).join('/')}`;
        if (!url.startsWith('https://')) return { ok: false, error: 'https only' };
        const controller = new AbortController();
        activeHfDownloads.set(downloadKey, controller);
        const res = await fetch(url, { headers: hfHeaders(), redirect: 'follow', signal: controller.signal });
        if (!res.ok || !res.body) return { ok: false, error: `HF ${res.status}` };
        const finalHost = new URL(res.url).hostname.toLowerCase();
        if (!/(^|\.)huggingface\.co$|(^|\.)hf\.co$/.test(finalHost)) {
            return { ok: false, error: `unexpected download host: ${finalHost}` };
        }

        tmp = dest + '.part';
        const nodeStream = Readable.fromWeb(res.body as Parameters<typeof Readable.fromWeb>[0]);
        const responseTotal = Number(res.headers.get('content-length') || 0);
        const total = sizeBytes && sizeBytes > 0 ? sizeBytes : responseTotal > 0 ? responseTotal : undefined;
        let received = 0;
        let lastProgressAt = 0;
        const reportProgress = () => {
            const now = Date.now();
            if (received > 0 && now - lastProgressAt < 120) return;
            lastProgressAt = now;
            win?.webContents.send('rd:hf-download:progress', {
                repo,
                file,
                bytes: received,
                total,
                percent: total ? Math.min(100, Math.floor((received / total) * 100)) : undefined,
                status: 'downloading',
            });
        };
        nodeStream.on('data', (chunk: Buffer) => {
            received += chunk.length;
            reportProgress();
        });
        reportProgress();
        await pipeline(nodeStream, fs.createWriteStream(tmp));
        received = fs.statSync(tmp).size;
        win?.webContents.send('rd:hf-download:progress', {
            repo,
            file,
            bytes: received,
            total,
            percent: 100,
            status: 'completed',
        });
        const bytes = fs.statSync(tmp).size;
        // sanity: if caller knew the size, require it to match before promoting the file
        if (typeof sizeBytes === 'number' && sizeBytes > 0 && bytes !== sizeBytes) {
            fs.rmSync(tmp, { force: true });
            return { ok: false, error: `size mismatch: got ${bytes}, expected ${sizeBytes}` };
        }
        if (sha256 && sha256File(tmp) !== sha256.toLowerCase()) {
            fs.rmSync(tmp, { force: true });
            return { ok: false, error: 'sha256 mismatch' };
        }
        fs.renameSync(tmp, dest);
        return { ok: true, path: dest, bytes };
    } catch (e) {
        if (tmp && fs.existsSync(tmp)) fs.rmSync(tmp, { force: true });
        const cancelled = activeHfDownloads.get(downloadKey)?.signal.aborted;
        if (cancelled) {
            win?.webContents.send('rd:hf-download:progress', {
                repo,
                file,
                bytes: 0,
                status: 'cancelled',
            });
            return { ok: false, error: 'cancelled' };
        }
        return { ok: false, error: String(e) };
    } finally {
        activeHfDownloads.delete(downloadKey);
    }
}

function listLocalModels(): { ok: boolean; models: { path: string; size: number; deletable: boolean }[] } {
    const models: { path: string; size: number; deletable: boolean }[] = [];
    try {
        const roots = [MODELS_DIR, REPO_ROOT];
        const seen = new Set<string>();
        for (const root of roots) {
            if (!fs.existsSync(root)) continue;
            for (const name of fs.readdirSync(root)) {
                const full = path.join(root, name);
                try {
                    const st = fs.statSync(full);
                    if (st.isFile() && name.toLowerCase().endsWith('.gguf') && !seen.has(full)) {
                        seen.add(full);
                        models.push({
                            path: full,
                            size: st.size,
                            deletable: path.resolve(root) === path.resolve(MODELS_DIR),
                        });
                    }

                } catch { /* ignore */ }
            }
        }
    } catch { /* ignore */ }
    return { ok: true, models };
}

function deleteLocalModel(filePath: string): { ok: boolean; error?: string } {
    try {
        const resolved = path.resolve(filePath);
        const modelsRoot = path.resolve(MODELS_DIR);
        if (!resolved.toLowerCase().endsWith('.gguf')) return { ok: false, error: 'only downloaded GGUF files can be deleted' };
        if (resolved !== modelsRoot && !resolved.startsWith(modelsRoot + path.sep)) {
            return { ok: false, error: 'file is outside the managed model directory' };
        }
        if (!fs.existsSync(resolved)) return { ok: false, error: 'file not found' };
        fs.rmSync(resolved, { force: true });
        const directory = path.dirname(resolved);
        if (directory !== modelsRoot && fs.readdirSync(directory).length === 0) {
            fs.rmdirSync(directory);
        }
        return { ok: true };
    } catch (error) {
        return { ok: false, error: String(error) };
    }
}

// ---------------- IPC ----------------

function registerIpc() {
    ipcMain.handle('rd:workflow:open', (_e, state: WorkflowEditorState) => {
        if (workflowWindow && !workflowWindow.isDestroyed()) {
            workflowWindow.webContents.send('rd:workflow:init', state);
            workflowWindow.focus();
            return { ok: true };
        }
        workflowWindow = new BrowserWindow({
            width: 620,
            height: 760,
            minWidth: 520,
            minHeight: 560,
            parent: win || undefined,
            show: false,
            title: 'Red Dokebi — Agent Workflow',
            backgroundColor: '#0f1115',
            autoHideMenuBar: true,
            webPreferences: {
                preload: path.join(__dirname, 'preload.js'),
                contextIsolation: true,
                nodeIntegration: false,
                sandbox: true,
                webSecurity: true,
            },
        });
        workflowWindow.removeMenu();
        workflowWindow.loadFile(path.join(__dirname, '..', 'workflow.html'));
        workflowWindow.once('ready-to-show', () => {
            workflowWindow?.webContents.send('rd:workflow:init', state);
            workflowWindow?.show();
        });
        workflowWindow.on('closed', () => { workflowWindow = null; });
        return { ok: true };
    });
    ipcMain.handle('rd:workflow:save', (_e, state: WorkflowEditorState) => {
        if (!win || win.isDestroyed()) return { ok: false };
        win.webContents.send('rd:workflow:updated', state);
        return { ok: true };
    });
    ipcMain.handle('rd:agent-editor:open', (_e, state: AgentEditorState) => {
        if (agentEditorWindow && !agentEditorWindow.isDestroyed()) {
            agentEditorWindow.webContents.send('rd:agent-editor:init', state);
            agentEditorWindow.focus();
            return { ok: true };
        }
        agentEditorWindow = new BrowserWindow({
            width: 680,
            height: 820,
            minWidth: 560,
            minHeight: 600,
            parent: win || undefined,
            show: false,
            title: `Red Dokebi — ${state.agent.name}`,
            backgroundColor: '#0f1115',
            autoHideMenuBar: true,
            webPreferences: {
                preload: path.join(__dirname, 'preload.js'),
                contextIsolation: true,
                nodeIntegration: false,
                sandbox: true,
                webSecurity: true,
            },
        });
        agentEditorWindow.removeMenu();
        agentEditorWindow.loadFile(path.join(__dirname, '..', 'agent.html'));
        agentEditorWindow.once('ready-to-show', () => {
            agentEditorWindow?.webContents.send('rd:agent-editor:init', state);
            agentEditorWindow?.show();
        });
        agentEditorWindow.on('closed', () => { agentEditorWindow = null; });
        return { ok: true };
    });
    ipcMain.handle('rd:agent-editor:save', (_e, state: AgentEditorState) => {
        if (!win || win.isDestroyed()) return { ok: false };
        win.webContents.send('rd:agent-editor:updated', state);
        return { ok: true };
    });
    ipcMain.handle('rd:cli-info', (): CliInfo => ({
        cliPath: CLI_PATH,
        cliExists: fs.existsSync(CLI_PATH),
        scenariosFile: SCENARIOS_FILE,
        scenariosFileExists: fs.existsSync(SCENARIOS_FILE),
        repoRoot: REPO_ROOT,
        modelsDir: MODELS_DIR,
        platform: process.platform,
    }));
    ipcMain.handle('rd:app-update-status', async () => {
        const currentVersion = app.getVersion();
        try {
            const manifestUrl = process.env.RED_DOKEBI_UPDATE_MANIFEST_URL;
            if (manifestUrl) {
                const parsedManifestUrl = new URL(manifestUrl);
                if (parsedManifestUrl.protocol !== 'https:') throw new Error('update manifest must use HTTPS');
                const response = await fetch(parsedManifestUrl, { signal: AbortSignal.timeout(10_000) });
                if (!response.ok) return { available: false, currentVersion, error: `update ${response.status}` };
                const manifest = await response.json() as { version?: string; url?: string };
                const latestVersion = String(manifest.version || '');
                return {
                    available: compareVersions(latestVersion, currentVersion) > 0,
                    currentVersion,
                    latestVersion,
                    url: manifest.url,
                };
            }
            const response = await fetch('https://api.github.com/repos/allmnet/red-dokebi-releases/releases/latest', {
                headers: { Accept: 'application/vnd.github+json', 'User-Agent': `Red-Dokebi/${currentVersion}` },
                signal: AbortSignal.timeout(10_000),
            });
            if (response.status === 404) return { available: false, currentVersion };
            if (!response.ok) return { available: false, currentVersion, error: `update ${response.status}` };
            const release = await response.json() as { tag_name?: string; html_url?: string; draft?: boolean; prerelease?: boolean };
            const latestVersion = String(release.tag_name || '').replace(/^v/, '');
            return {
                available: !release.draft && !release.prerelease && compareVersions(latestVersion, currentVersion) > 0,
                currentVersion,
                latestVersion,
                url: release.html_url,
            };
        } catch (error) {
            return { available: false, currentVersion, error: String(error) };
        }
    });
    ipcMain.handle('rd:app-update-open', async (_e, rawUrl: string) => {
        try {
            const url = new URL(rawUrl);
            if (url.protocol !== 'https:' || !/(^|\.)github\.com$/.test(url.hostname)) {
                return { ok: false };
            }
            await shell.openExternal(url.toString());
            return { ok: true };
        } catch {
            return { ok: false };
        }
    });

    ipcMain.handle('rd:scenarios', () =>
        runCli(['scenarios', '--scenarios-file', activeScenariosFile()]));

    ipcMain.handle('rd:check', (_e, req: SafetyCheckRequest) =>
        runCli([
            'check',
            '--target', req.target ?? '',
            '--scope', req.scope ?? '',
            '--authorized', req.authorized ? 'true' : 'false',
            '--profile', 'observation',
        ]));

    ipcMain.handle('rd:scan', (_e, req: ScanRequest) => startScan(req));
    ipcMain.handle('rd:scan:cancel', () => ({ cancelled: cancelScan() }));
    ipcMain.handle('rd:scan:execution-response', (_e, id: string, approved: boolean) => ({
        ok: respondToExecution(id, approved),
    }));
    ipcMain.handle('rd:runs:list', () => ({
        ok: true,
        sessions: readRunSessions()
            .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
            .map(({ request: _request, ...metadata }) => metadata),
    }));
    ipcMain.handle('rd:runs:resume', (_e, runId: string) => resumeRun(runId ?? ''));

    ipcMain.handle('rd:model-info', (_e, gguf: string) => runCli(['model-info', '--reference', gguf ?? '']));

    ipcMain.handle('rd:pick-gguf', async () => {
        const res = await dialog.showOpenDialog(win ?? undefined!, {
            title: 'GGUF 모델 선택',
            filters: [{ name: 'GGUF models', extensions: ['gguf'] }],
            properties: ['openFile'],
        });
        if (res.canceled || res.filePaths.length === 0) return null;
        return res.filePaths[0];
    });

    ipcMain.handle('rd:open-reports', async (_e, dir?: string) => {
        const target = dir && dir.trim() ? dir : REPORTS_DIR;
        fs.mkdirSync(target, { recursive: true });
        await shell.openPath(target);
    });

    ipcMain.handle('rd:hf-search', (_e, q: string) => hfSearch(q ?? ''));
    ipcMain.handle('rd:hf-tree', (_e, repo: string) => hfTree(repo ?? ''));
    ipcMain.handle('rd:hf-download', (_e, repo: string, file: string, sizeBytes?: number) =>
        hfDownload(repo ?? '', file ?? '', sizeBytes));
    ipcMain.handle('rd:hf-download-cancel', (_e, repo: string, file: string) => {
        const controller = activeHfDownloads.get(hfDownloadKey(repo ?? '', file ?? ''));
        if (!controller) return { cancelled: false };
        controller.abort();
        return { cancelled: true };
    });
    ipcMain.handle('rd:list-local-models', () => listLocalModels());
    ipcMain.handle('rd:delete-local-model', (_e, filePath: string) => deleteLocalModel(filePath ?? ''));

    ipcMain.handle('rd:red-auth-start', async () => {
        try {
            const response = await fetch(`${RED_BASE_URL}/api/red/oauth/device`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    client_id: RED_CLIENT_ID,
                    device_name: process.env.COMPUTERNAME || 'Red Dokebi Windows',
                    device_fingerprint: cryptoFingerprint(),
                    app_version: app.getVersion(),
                    scope: 'catalog.read artifact.download library.write telemetry.write publish',
                }),
            });
            const data = await response.json() as Record<string, unknown>;
            if (!response.ok) return { ok: false, error: String(data.error_description || '연결 시작 실패') };
            if (!writeEncrypted(RED_CREDENTIAL_FILE, {
                accessToken: '', refreshToken: '', expiresAt: 0, scope: String(data.scope || ''),
                deviceCode: String(data.device_code || ''), userCode: String(data.user_code || ''),
                pollInterval: Number(data.interval || 5), expiresIn: Number(data.expires_in || 600),
            })) return { ok: false, error: 'Windows에서 자격 증명 암호화를 사용할 수 없습니다.' };
            await shell.openExternal(String(data.verification_uri_complete || `${RED_BASE_URL}/red/device?code=${data.user_code}`));
            return { ok: true, userCode: String(data.user_code), verificationUri: String(data.verification_uri_complete) };
        } catch (error) {
            return { ok: false, error: String(error) };
        }
    });

    ipcMain.handle('rd:red-auth-poll', async () => {
        try {
            const pending = readEncrypted<RedCredentials>(RED_CREDENTIAL_FILE);
            if (!pending?.deviceCode) return { ok: false, status: 'not_started' };
            const response = await fetch(`${RED_BASE_URL}/api/red/oauth/token`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: new URLSearchParams({
                    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
                    client_id: RED_CLIENT_ID,
                    device_code: pending.deviceCode,
                }),
            });
            const data = await response.json() as Record<string, unknown>;
            if (!response.ok) {
                const status = String(data.error || 'failed');
                return { ok: false, status, error: status === 'authorization_pending' ? undefined : String(data.error_description || status) };
            }
            const credentials: RedCredentials = {
                accessToken: String(data.access_token),
                refreshToken: String(data.refresh_token || ''),
                expiresAt: Date.now() + Number(data.expires_in || 900) * 1000,
                scope: String(data.scope || ''),
            };
            const me = await fetch(`${RED_BASE_URL}/api/red/v1/me`, { headers: { Authorization: `Bearer ${credentials.accessToken}` } });
            if (me.ok) credentials.username = String(((await me.json()) as { identity?: { username?: string } }).identity?.username || '');
            if (!writeEncrypted(RED_CREDENTIAL_FILE, credentials)) return { ok: false, status: 'storage_error', error: '자격 증명 저장 실패' };
            return { ok: true, status: 'connected' };
        } catch (error) {
            return { ok: false, status: 'failed', error: String(error) };
        }
    });

    ipcMain.handle('rd:red-auth-status', (): RedAuthStatus => {
        const credentials = readEncrypted<RedCredentials>(RED_CREDENTIAL_FILE);
        if (credentials?.accessToken) return { connected: true, username: credentials.username };
        if (credentials?.deviceCode) return { connected: false, pending: true, userCode: credentials.userCode };
        return { connected: false };
    });

    ipcMain.handle('rd:red-auth-logout', async () => {
        try {
            await redRequest('/api/red/oauth/revoke', { method: 'POST' });
        } catch { /* local sign-out still clears pending or expired credentials */ }
        fs.rmSync(RED_CREDENTIAL_FILE, { force: true });
        return { ok: true };
    });

    ipcMain.handle('rd:red-catalog', async (_e, q?: string) => {
        try {
            const url = new URL(`${RED_BASE_URL}/api/red/v1/catalog`);
            if (q) url.searchParams.set('q', q);
            const response = await fetch(url, { cache: 'no-store' });
            const body = await response.json() as { items?: RedCatalogItem[]; message?: string };
            if (!response.ok) return { ok: false, items: [], error: body.message || `HTTP ${response.status}` };
            return { ok: true, items: body.items || [] };
        } catch (error) {
            return { ok: false, items: [], error: String(error) };
        }
    });

    ipcMain.handle('rd:red-catalog-detail', async (_e, id: string) => {
        try {
            const response = await fetch(`${RED_BASE_URL}/api/red/v1/catalog/${encodeURIComponent(id)}`, { cache: 'no-store' });
            const detail = await response.json() as RedCatalogDetail & { message?: string };
            return response.ok ? { ok: true, detail } : { ok: false, error: detail.message || `HTTP ${response.status}` };
        } catch (error) {
            return { ok: false, error: String(error) };
        }
    });

    ipcMain.handle('rd:red-install', async (_e, id: string, version: number) => {
        try {
            const response = await redRequest(`/api/red/v1/catalog/${encodeURIComponent(id)}/download`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ version }),
            });
            const data = await response.json() as { package?: RedMarketPackage; packageSha256?: string; message?: string };
            if (!response.ok || !data.package) return { ok: false, error: data.message || `HTTP ${response.status}` };
            const calculated = createHash('sha256').update(canonicalJson(data.package)).digest('hex');
            if (!data.packageSha256 || !/^[a-f0-9]{64}$/i.test(data.packageSha256) || calculated !== data.packageSha256.toLowerCase()) {
                return { ok: false, error: 'package sha256 missing or mismatched' };
            }
            const previousPackages = readInstalledPackages();
            const previous = previousPackages.find((entry) => entry.itemId === id);
            const installed = previousPackages.filter((entry) => entry.itemId !== id);
            const previousModel = previous?.package.model;
            const nextModel = data.package.model;
            const sameModel = previousModel && nextModel
                && previousModel.provider === nextModel.provider
                && previousModel.repository === nextModel.repository
                && previousModel.revision === nextModel.revision
                && previousModel.file === nextModel.file;
            const entry: RedInstalledPackage = {
                itemId: id,
                version,
                package: data.package,
                installedAt: new Date().toISOString(),
                ...(sameModel && previous?.modelPath ? { modelPath: previous.modelPath } : {}),
            };
            installed.push(entry);
            writeInstalledPackages(installed);
            rebuildInstalledScenarios(installed);
            return { ok: true, installed: entry };
        } catch (error) {
            return { ok: false, error: String(error) };
        }
    });

    ipcMain.handle('rd:red-installed', () => ({ ok: true, packages: readInstalledPackages() }));

    ipcMain.handle('rd:red-download-model', async (_e, itemId: string) => {
        const installed = readInstalledPackages();
        const entry = installed.find((item) => item.itemId === itemId);
        const model = entry?.package.model;
        if (!entry || !model) return { ok: false, error: '설치된 시나리오 모델 참조가 없습니다.' };
        const result = await hfDownload(model.repository, model.file, model.sizeBytes, model.revision, model.sha256);
        if (result.ok && result.path) {
            entry.modelPath = result.path;
            writeInstalledPackages(installed);
        }
        return result;
    });

    ipcMain.handle('rd:red-publish', async (_e, pkg: RedMarketPackage) => {
        try {
            const response = await redRequest('/api/red/v1/catalog', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(pkg),
            });
            const data = await response.json() as Record<string, unknown>;
            return response.ok
                ? { ok: true, id: String(data.id || ''), version: Number(data.version || 1), status: String(data.status || 'published') }
                : { ok: false, error: String(data.message || '게시 실패'), findings: Array.isArray(data.findings) ? data.findings.map(String) : [] };
        } catch (error) {
            return { ok: false, error: String(error) };
        }
    });

    ipcMain.handle('rd:red-telemetry', (_e, enabled: boolean) => {
        fs.mkdirSync(RED_CONFIG_DIR, { recursive: true });
        fs.writeFileSync(RED_TELEMETRY_FILE, JSON.stringify({ enabled }), { mode: 0o600 });
        return { ok: true, enabled };
    });
    ipcMain.handle('rd:red-telemetry-enabled', () => {
        return telemetryEnabled();
    });
    ipcMain.handle('rd:red-managers', async (_e, itemId: string) => {
        try {
            const response = await redRequest(`/api/red/v1/catalog/${encodeURIComponent(itemId)}/managers`);
            const data = await response.json() as { managers?: RedManager[]; message?: string };
            return response.ok ? { ok: true, managers: data.managers || [] } : { ok: false, managers: [], error: data.message || '관리 인원 조회 실패' };
        } catch (error) {
            return { ok: false, managers: [], error: String(error) };
        }
    });
    ipcMain.handle('rd:red-add-manager', async (_e, itemId: string, username: string) => {
        try {
            const response = await redRequest(`/api/red/v1/catalog/${encodeURIComponent(itemId)}/managers`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username }),
            });
            const data = await response.json() as { manager?: RedManager; message?: string };
            return response.ok ? { ok: true, manager: data.manager } : { ok: false, error: data.message || '관리 인원 추가 실패' };
        } catch (error) {
            return { ok: false, error: String(error) };
        }
    });
    ipcMain.handle('rd:red-remove-manager', async (_e, itemId: string, userId: string) => {
        try {
            const url = new URL(`/api/red/v1/catalog/${encodeURIComponent(itemId)}/managers`, RED_BASE_URL);
            url.searchParams.set('userId', userId);
            const response = await redRequest(`${url.pathname}${url.search}`, { method: 'DELETE' });
            const data = await response.json() as { message?: string };
            return response.ok ? { ok: true } : { ok: false, error: data.message || '관리 인원 제거 실패' };
        } catch (error) {
            return { ok: false, error: String(error) };
        }
    });
    ipcMain.handle('rd:model-profiles', () => ({ ok: true, profiles: readModelProfiles().map(publicModelProfile) }));
    ipcMain.handle('rd:model-profile-save', (_e, input: ModelBinding & { apiToken?: string }) => {
        try {
            const profiles = readModelProfiles();
            const existing = profiles.findIndex((profile) => profile.id === input.id);
            const normalized: StoredModelProfile = {
                ...input,
                id: input.id || randomUUID(),
                label: String(input.label || input.model || 'Unnamed model').slice(0, 120),
                apiToken: input.apiToken || profiles[existing]?.apiToken,
            };
            if (existing >= 0) profiles[existing] = normalized;
            else profiles.push(normalized);
            writeModelProfiles(profiles);
            return { ok: true, profile: publicModelProfile(normalized) };
        } catch (error) {
            return { ok: false, error: String(error) };
        }
    });
    ipcMain.handle('rd:model-profile-delete', (_e, id: string) => {
        writeModelProfiles(readModelProfiles().filter((profile) => profile.id !== id));
        return { ok: true };
    });
    ipcMain.handle('rd:agent-profiles-save', (_e, agents: AgentRuntimeProfile[]) => {
        fs.mkdirSync(RED_CONFIG_DIR, { recursive: true });
        const normalized = agents.map((agent) => ({
            ...agent,
            systemPrompt: agent.systemPrompt?.slice(0, 8_000),
            safetyPolicy: agent.safetyPolicy?.slice(0, 8_000),
        }));
        fs.writeFileSync(AGENT_PROFILES_FILE, JSON.stringify(normalized), { mode: 0o600 });
        return { ok: true };
    });
    ipcMain.handle('rd:agent-profiles-load', () => {
        try {
            const agents = JSON.parse(fs.readFileSync(AGENT_PROFILES_FILE, 'utf8')) as AgentRuntimeProfile[];
            return { ok: true, agents: Array.isArray(agents) ? agents : [] };
        } catch {
            return { ok: true, agents: [] };
        }
    });
    ipcMain.handle('rd:scenario-save', (_e, scenario: Scenario) => {
        try {
            let overrides: Record<string, Scenario> = {};
            try { overrides = JSON.parse(fs.readFileSync(SCENARIO_OVERRIDES_FILE, 'utf8')) as Record<string, Scenario>; } catch { overrides = {}; }
            overrides[scenario.id] = scenario;
            fs.mkdirSync(RED_CONFIG_DIR, { recursive: true });
            fs.writeFileSync(SCENARIO_OVERRIDES_FILE, JSON.stringify(overrides, null, 2), { mode: 0o600 });
            rebuildInstalledScenarios();
            return { ok: true };
        } catch (error) {
            return { ok: false, error: String(error) };
        }
    });
}

function cryptoFingerprint() {
    const hostname = process.env.COMPUTERNAME || process.env.HOSTNAME || process.env.USER || '';
    return createHash('sha256').update(`${process.platform}:${process.arch}:${hostname}`).digest('hex');
}

function compareVersions(left: string, right: string) {
    const normalize = (value: string) => value
        .replace(/^v/, '')
        .split(/[.+-]/)[0]
        .split('.')
        .map((part) => Number(part) || 0);
    const a = normalize(left);
    const b = normalize(right);
    for (let index = 0; index < Math.max(a.length, b.length); index++) {
        const delta = (a[index] || 0) - (b[index] || 0);
        if (delta !== 0) return delta;
    }
    return 0;
}

// ---------------- window ----------------

function createWindow() {
    win = new BrowserWindow({
        width: 1180,
        height: 800,
        minWidth: 900,
        minHeight: 680,
        show: false,
        backgroundColor: '#0f1115',
        title: 'Red Dokebi — 레드 도깨비',
        ...(process.platform === 'win32' ? {
            titleBarStyle: 'hidden' as const,
            titleBarOverlay: {
                color: '#0f1115',
                symbolColor: '#e7eaf0',
                height: 40,
            },
        } : {}),
        webPreferences: {
            preload: path.join(__dirname, 'preload.js'),
            contextIsolation: true,
            nodeIntegration: false,
            sandbox: true,
            webSecurity: true,
            allowRunningInsecureContent: false,
            devTools: !app.isPackaged,
        },
    });

    win.removeMenu();
    win.webContents.on('did-fail-load', (_e, code, desc, url) => {
        // eslint-disable-next-line no-console
        console.log('DID_FAIL_LOAD ' + code + ' ' + desc + ' ' + url);
    });
    win.loadFile(path.join(__dirname, '..', 'index.html'));
    win.once('ready-to-show', () => win?.show());
    win.on('closed', () => (win = null));

    if (process.env.RD_VERIFY === '1') {
        win.webContents.once('did-finish-load', () => void runVerify(win!));
    }
}

async function runVerify(w: BrowserWindow) {
    try {
        // let renderer initialize
        await new Promise((r) => setTimeout(r, 1200));
        const probe = `(async () => {
            const errs = window.__rd_errors || [];
            const count = (s) => document.querySelectorAll(s).length;
            const api = window.redDokebi || {};
            let scenariosCount = null, cliInfo = null, safety = null;
            try { const s = await api.scenarios(); scenariosCount = s.count ?? (s.scenarios||[]).length; } catch (e) { errs.push('scenarios: '+e); }
            try { cliInfo = await api.cliInfo(); } catch (e) { errs.push('cliInfo: '+e); }
            try { safety = await api.checkSafety({target:'https://dokebi.org', scope:'dokebi.org', authorized:true}); } catch (e) { errs.push('checkSafety: '+e); }
            // agent add/delete
            const before = count('.agent-card');
            document.querySelector('#addAgent')?.click();
            const afterAdd = count('.agent-card');
            document.querySelectorAll('.agent-card .more')[0]?.click();
            const menuOpen = !!document.querySelector('.agent-menu');
            document.querySelector('.agent-menu [data-act="delete"]')?.click();
            const afterDelete = count('.agent-card');
            // scenario dropdown
            document.querySelector('#scenarioField')?.click();
            const scenarioOpen = !!document.querySelector('#scenarioList');
            const opts = count('#scenarioList .opt');
            document.querySelector('#scenarioField')?.click();
            return {
                title: document.title,
                hasRail: !!document.querySelector('.rail'),
                navCount: count('.nav-item'),
                hasCenter: !!document.querySelector('.center'),
                hasRight: !!document.querySelector('.right'),
                hasSplitter: !!document.querySelector('#splitter'),
                hasRun: !!document.querySelector('#run'),
                hasStop: !!document.querySelector('#stop'),
                hasAddAgent: !!document.querySelector('#addAgent'),
                agentBefore: before, agentAfterAdd: afterAdd, agentMenuOpen: menuOpen, agentAfterDelete: afterDelete,
                agentCountText: document.querySelector('#agentCount')?.textContent ?? null,
                agentsHtmlLen: (document.querySelector('#agents')?.innerHTML || '').length,
                agentsHtmlHead: (document.querySelector('#agents')?.innerHTML || '').slice(0, 200),
                scenarioOpen, scenarioOptions: opts,
                scenariosCount, cliInfo, safetyOk: safety && safety.ok,
                apiKeys: Object.keys(api),
                errors: errs,
            };
        })()`;
        const result = await w.webContents.executeJavaScript(probe);
        // optional end-to-end scan check (RD_VERIFY_SCAN=1): local tiny GGUF + in-scope local server
        if (process.env.RD_VERIFY_SCAN === '1') {
            const scanResult = await w.webContents.executeJavaScript(`(async () => {
                const done = new Promise((resolve) => {
                    const off = window.redDokebi.onScanDone((r) => { off(); resolve(r); });
                });
                const started = await window.redDokebi.scan({
                    gguf: ${JSON.stringify(process.env.RD_TEST_GGUF || '')},
                    target: ${JSON.stringify(process.env.RD_TEST_TARGET || 'http://127.0.0.1:8123/')},
                    scope: ${JSON.stringify(process.env.RD_TEST_SCOPE || '127.0.0.1')},
                    scenarioId: 'A05-001',
                    authorized: true,
                    agentId: 'agent-1',
                    maxTokens: 64,
                });
                const res = await done;
                return { started, ok: res.ok, finding_count: res.finding_count, kind: res.kind, error: res.error, report_dir: res.report_dir };
            })()`);
            (result as Record<string, unknown>).scanResult = scanResult;
        }

        // eslint-disable-next-line no-console
        console.log('RD_VERIFY ' + JSON.stringify(result));
    } catch (e) {
        // eslint-disable-next-line no-console
        console.log('RD_VERIFY ' + JSON.stringify({ ok: false, error: String(e) }));
    } finally {
        app.quit();
    }
}

// ---------------- security hardening ----------------

// Friendly app name (affects userData dir, title); safe before ready.
app.setName('Red Dokebi');

app.whenReady().then(() => {
    // Writable outputs outside the (possibly read-only) install directory.
    WRITABLE_ROOT = app.isPackaged ? app.getPath('userData') : REPO_ROOT;
    MODELS_DIR = path.join(WRITABLE_ROOT, 'models');
    REPORTS_DIR = path.join(WRITABLE_ROOT, 'reports');
    RED_CONFIG_DIR = path.join(WRITABLE_ROOT, '.red-dokebi');
    RED_CREDENTIAL_FILE = path.join(RED_CONFIG_DIR, 'credentials.bin');
    RED_PACKAGES_FILE = path.join(RED_CONFIG_DIR, 'packages.json');
    RED_TELEMETRY_FILE = path.join(RED_CONFIG_DIR, 'telemetry.json');
    MODEL_PROFILES_FILE = path.join(RED_CONFIG_DIR, 'model-profiles.bin');
    AGENT_PROFILES_FILE = path.join(RED_CONFIG_DIR, 'agent-profiles.json');
    SCENARIO_OVERRIDES_FILE = path.join(RED_CONFIG_DIR, 'scenario-overrides.json');
    rebuildInstalledScenarios();
    try { fs.mkdirSync(MODELS_DIR, { recursive: true }); fs.mkdirSync(REPORTS_DIR, { recursive: true }); } catch { /* ignore */ }

    // Deny all permission requests; nothing remote is loaded.
    session.defaultSession.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
    session.defaultSession.setPermissionCheckHandler(() => false);

    app.on('web-contents-created', (_e, contents) => {
        contents.on('will-navigate', (e) => e.preventDefault());
        contents.setWindowOpenHandler(() => ({ action: 'deny' }));
        contents.on('will-attach-webview', (e) => e.preventDefault());
    });

    registerIpc();
    createWindow();

    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
});

app.on('window-all-closed', () => {
    cancelScan();
    if (process.platform !== 'darwin') app.quit();
});

app.on('before-quit', () => cancelScan());
