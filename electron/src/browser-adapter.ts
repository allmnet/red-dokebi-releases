import * as fs from 'node:fs';
import * as path from 'node:path';
import type { ElectronApplication, Page } from 'playwright-core';
import { _electron as electronPlaywright } from 'playwright-core';

export type BrowserAction = 'navigate' | 'click' | 'fill' | 'screenshot';
export type BrowserExecutionProfile = 'observation' | 'controlled-validation' | 'intrusive-lab';

export interface BrowserAuthorization {
    authorized: boolean;
    scope: string[];
    capabilities: string[];
    lab_authorized?: boolean;
    isolated_lab?: boolean;
}

export interface BrowserRequest {
    id?: string;
    command: 'browser';
    action: BrowserAction;
    url: string;
    selector?: string;
    value?: string;
    authorization: BrowserAuthorization;
    execution_profile?: BrowserExecutionProfile;
    dry_run?: boolean;
    timeout_ms?: number;
    request_log_limit?: number;
    screenshot_name?: string;
}

export interface BrowserPlan {
    action: BrowserAction;
    target: string;
    selector?: string;
    scope: string[];
    requires_interaction: boolean;
    persistent_profile: boolean;
    dry_run: true;
}

interface HarEntry {
    started_at: string;
    duration_ms?: number;
    request: {
        method: string;
        url: string;
        headers: Record<string, string>;
        post_data?: string;
    };
    response?: {
        status: number;
        headers: Record<string, string>;
    };
}

const sensitiveHeader = /authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|token|secret/i;
const sensitiveQuery = /pass(word)?|token|secret|api[_-]?key|authorization|session|cookie/i;
const safeScreenshotName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.png$/;

function hostFromScope(raw: string): string {
    const value = raw.trim();
    if (value.includes('://')) {
        const parsed = new URL(value);
        if (!parsed.hostname) throw new Error('scope URL has no host');
        if (parsed.username || parsed.password) throw new Error('credentials are not allowed in scope');
        return parsed.hostname.toLowerCase();
    }
    if (!value || /[/@:\s]/.test(value)) throw new Error('scope entries must be hosts or full URLs');
    return value.replace(/\.$/, '').toLowerCase();
}

export function checkBrowserScope(rawUrl: string, scope: string[]): URL {
    const parsed = new URL(rawUrl);
    if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('only HTTP(S) browser targets are allowed');
    if (parsed.username || parsed.password) throw new Error('credentials in target URLs are not allowed');
    const hosts = scope.map(hostFromScope);
    const host = parsed.hostname.toLowerCase();
    if (!hosts.length || !hosts.some((allowed) => host === allowed || host.endsWith(`.${allowed}`))) {
        throw new Error('browser target is outside explicit scope');
    }
    return parsed;
}

export function redactBrowserText(input: string, secret?: string): string {
    let output = input;
    if (secret) output = output.split(secret).join('[REDACTED]');
    for (const marker of [
        'authorization', 'password', 'passwd', 'api_key', 'api-key', 'token', 'secret', 'cookie',
    ]) {
        const expression = new RegExp(`(${marker})(["']?\\s*[:=]\\s*["']?)([^\\s,;&}"']+)`, 'gi');
        output = output.replace(expression, '$1$2[REDACTED]');
    }
    return output;
}

export function sanitizeBrowserUrl(rawUrl: string): string {
    const parsed = new URL(rawUrl);
    parsed.username = '';
    parsed.password = '';
    for (const key of [...parsed.searchParams.keys()]) {
        if (sensitiveQuery.test(key)) parsed.searchParams.set(key, '[REDACTED]');
    }
    return parsed.toString();
}

export function sanitizeBrowserHeaders(headers: Record<string, string>): Record<string, string> {
    return Object.fromEntries(
        Object.entries(headers).map(([key, value]) => [
            key,
            sensitiveHeader.test(key) ? '[REDACTED]' : redactBrowserText(value),
        ]),
    );
}

export function planBrowserRequest(request: BrowserRequest): BrowserPlan {
    validateBrowserRequest(request);
    checkBrowserScope(request.url, request.authorization.scope);
    return {
        action: request.action,
        target: sanitizeBrowserUrl(request.url),
        ...(request.selector ? { selector: request.selector } : {}),
        scope: request.authorization.scope.map(hostFromScope),
        requires_interaction: request.action === 'click' || request.action === 'fill',
        persistent_profile: true,
        dry_run: true,
    };
}

function validateBrowserRequest(request: BrowserRequest): void {
    if (request.command !== 'browser') throw new Error('invalid browser worker command');
    if (!request.authorization?.authorized) throw new Error('explicit browser authorization is required');
    if (!Array.isArray(request.authorization.scope) || request.authorization.scope.length === 0) {
        throw new Error('explicit browser scope is required');
    }
    if (!['navigate', 'click', 'fill', 'screenshot'].includes(request.action)) {
        throw new Error('unsupported browser action');
    }
    const capabilities = new Set(request.authorization.capabilities.map((item) => item.toLowerCase()));
    const profile = request.execution_profile ?? 'observation';
    const interactive = request.action === 'click' || request.action === 'fill';
    if (!capabilities.has(interactive ? 'browser-interact' : 'browser-read')) {
        throw new Error(`capability ${interactive ? 'browser-interact' : 'browser-read'} is required`);
    }
    if (interactive && (
        profile === 'observation'
        || !request.authorization.lab_authorized
    )) {
        throw new Error('browser interaction requires controlled authorization');
    }
    if ((request.action === 'click' || request.action === 'fill' || request.action === 'screenshot')
        && !request.selector && request.action !== 'screenshot') {
        throw new Error(`${request.action} requires selector`);
    }
    if (request.action === 'fill' && typeof request.value !== 'string') throw new Error('fill requires value');
    if (request.selector && request.selector.length > 2048) throw new Error('browser selector is too long');
    if (request.value && request.value.length > 64 * 1024) throw new Error('fill value is too large');
    if (request.screenshot_name && !safeScreenshotName.test(request.screenshot_name)) {
        throw new Error('invalid screenshot name');
    }
}

interface RateState {
    window_started_ms: number;
    count: number;
    last_action_ms: number;
}

function checkRate(profileDir: string): void {
    const now = Date.now();
    const stateFile = path.join(profileDir, 'browser-rate.json');
    const lockFile = `${stateFile}.lock`;
    fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
    let lock: number | undefined;
    try {
        lock = fs.openSync(lockFile, 'wx', 0o600);
        let state: RateState = { window_started_ms: now, count: 0, last_action_ms: 0 };
        try {
            state = JSON.parse(fs.readFileSync(stateFile, 'utf8')) as RateState;
        } catch { /* first request */ }
        if (now - state.window_started_ms >= 60_000) {
            state = { window_started_ms: now, count: 0, last_action_ms: 0 };
        }
        const minimumInterval = Math.min(30_000, Math.max(250, Number(process.env.RED_DOKEBI_BROWSER_MIN_INTERVAL_MS) || 350));
        const maximumActions = Math.min(60, Math.max(1, Number(process.env.RED_DOKEBI_BROWSER_MAX_ACTIONS) || 30));
        if (state.count >= maximumActions) throw new Error('browser rate budget exhausted');
        if (state.last_action_ms && now - state.last_action_ms < minimumInterval) {
            throw new Error('browser request rate limit exceeded');
        }
        state.count += 1;
        state.last_action_ms = now;
        const temporary = `${stateFile}.pending`;
        fs.writeFileSync(temporary, JSON.stringify(state), { mode: 0o600 });
        fs.renameSync(temporary, stateFile);
    } catch (error) {
        const detail = error as NodeJS.ErrnoException;
        if (detail.code === 'EEXIST') throw new Error('another browser action is already running');
        throw error;
    } finally {
        if (lock !== undefined) {
            fs.closeSync(lock);
            fs.rmSync(lockFile, { force: true });
        }
    }
}

function recordHar(page: Page, scope: string[], limit: number): () => HarEntry[] {
    const entries: HarEntry[] = [];
    const pending = new Map<object, HarEntry>();
    page.on('request', (request) => {
        let url: string;
        try {
            url = sanitizeBrowserUrl(checkBrowserScope(request.url(), scope).toString());
        } catch {
            return;
        }
        if (entries.length >= limit) return;
        const entry: HarEntry = {
            started_at: new Date().toISOString(),
            request: {
                method: request.method(),
                url,
                headers: sanitizeBrowserHeaders(request.headers()),
                ...(request.postData() ? { post_data: '[REDACTED]' } : {}),
            },
        };
        entries.push(entry);
        pending.set(request, entry);
    });
    page.on('response', (response) => {
        const entry = pending.get(response.request());
        if (!entry) return;
        entry.duration_ms = Math.max(0, Date.now() - Date.parse(entry.started_at));
        entry.response = {
            status: response.status(),
            headers: sanitizeBrowserHeaders(response.headers()),
        };
    });
    return () => entries;
}

function cleanEnvironment(): Record<string, string> {
    return Object.fromEntries(
        Object.entries(process.env)
            .filter((entry): entry is [string, string] => entry[1] !== undefined && entry[0] !== 'ELECTRON_RUN_AS_NODE'),
    );
}

async function launchBrowser(profileDir: string, timeout: number): Promise<ElectronApplication> {
    const executablePath = process.env.RED_DOKEBI_BROWSER_EXECUTABLE || process.execPath;
    const runtimePath = process.env.RED_DOKEBI_BROWSER_RUNTIME
        || path.join(__dirname, 'browser-runtime.js');
    return electronPlaywright.launch({
        executablePath,
        args: [runtimePath, '--no-sandbox'],
        env: {
            ...cleanEnvironment(),
            RED_DOKEBI_BROWSER_PROFILE_DIR: profileDir,
        },
        timeout,
    });
}

export async function executeBrowserRequest(request: BrowserRequest): Promise<Record<string, unknown>> {
    validateBrowserRequest(request);
    const target = checkBrowserScope(request.url, request.authorization.scope);
    if (request.dry_run) return { ...planBrowserRequest(request) };

    const profileDir = process.env.RED_DOKEBI_BROWSER_PROFILE_DIR;
    if (!profileDir || !path.isAbsolute(profileDir)) {
        throw new Error('a persistent browser profile directory was not configured');
    }
    checkRate(profileDir);
    const timeout = Math.min(60_000, Math.max(1_000, request.timeout_ms ?? 20_000));
    const logLimit = Math.min(500, Math.max(1, request.request_log_limit ?? 100));
    const application = await launchBrowser(profileDir, timeout);
    try {
        const page = await application.firstWindow({ timeout });
        page.setDefaultTimeout(timeout);
        const har = recordHar(page, request.authorization.scope, logLimit);
        await page.route('**/*', async (route) => {
            try {
                checkBrowserScope(route.request().url(), request.authorization.scope);
                await route.continue();
            } catch {
                await route.abort('blockedbyclient');
            }
        });
        await page.goto(target.toString(), { waitUntil: 'domcontentloaded', timeout });
        checkBrowserScope(page.url(), request.authorization.scope);

        if (request.action === 'fill') {
            await page.locator(request.selector!).fill(request.value!, { timeout });
        } else if (request.action === 'click') {
            await page.locator(request.selector!).click({ timeout });
        }
        await page.waitForTimeout(200);
        checkBrowserScope(page.url(), request.authorization.scope);

        let screenshot: string | undefined;
        if (request.action === 'screenshot') {
            const name = request.screenshot_name ?? `browser-${Date.now()}.png`;
            const artifactDir = path.join(profileDir, 'artifacts');
            fs.mkdirSync(artifactDir, { recursive: true, mode: 0o700 });
            screenshot = path.join(artifactDir, name);
            await page.screenshot({ path: screenshot, fullPage: true, type: 'png' });
        }

        return {
            action: request.action,
            url: sanitizeBrowserUrl(page.url()),
            title: (await page.title()).slice(0, 500),
            persistent_profile: true,
            ...(screenshot ? { screenshot } : {}),
            har: { log: { version: '1.2', creator: 'red-dokebi-browser', entries: har() } },
        };
    } finally {
        await application.close();
    }
}

export async function browserProtocolLine(line: string): Promise<string> {
    let request: BrowserRequest | undefined;
    try {
        request = JSON.parse(line) as BrowserRequest;
        return JSON.stringify({
            ok: true,
            id: request.id,
            ...(await executeBrowserRequest(request)),
        });
    } catch (error) {
        const message = redactBrowserText(
            error instanceof Error ? error.message : String(error),
            request?.value,
        );
        return JSON.stringify({ ok: false, id: request?.id, kind: 'browser', error: message });
    }
}
