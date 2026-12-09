// Renderer. No node access; only window.redDokebi. Builds DOM with textContent (no HTML injection).
// Safety is re-enforced in Rust; UI never injects target/scenario strings as HTML.
// This file is intentionally NOT a module: compiled with tsc module=none (classic script).

const api = window.redDokebi;
const DEFAULT_AGENT_SYSTEM_PROMPT = 'Perform authorized security testing. Plan bounded evidence collection, choose only registered tools, and report facts separately from hypotheses.';
const DEFAULT_AGENT_SAFETY_POLICY = 'Stay inside the approved target and scope. Never bypass Rust tool, capability, request-budget, or execution-profile controls. Do not change state unless the selected profile and approvals explicitly allow it; never expose secrets in output.';

// surface runtime errors for verification / debugging
window.__rd_errors = window.__rd_errors || [];
window.addEventListener('error', (e) => window.__rd_errors.push(String(e.message)));
window.addEventListener('unhandledrejection', (e) =>
    window.__rd_errors.push(String((e as PromiseRejectionEvent).reason)));

// ---------------- state ----------------

interface AppState {
    nav: number;
    scenarios: RdScenario[];
    scenarioIndex: number;
    scenarioOpen: boolean;
    authorized: boolean;
    gguf: string;
    target: string;
    scope: string;
    targetCategory: 'web' | 'api' | 'android' | 'ios' | 'source';
    running: boolean;
    agents: RdAgent[];
    selectedAgent: number;
    nextAgentId: number;
    agentMenu: number | null;
    theme: 'dark' | 'light';
    lastReportDir: string;
    lastFindings: RdFinding[];
    lastOutput: string;
    lastRunId: string;
    redItems: RdRedItem[];
    redInstalled: RdRedInstalled[];
    redAuth: { connected: boolean; username?: string; pending?: boolean; userCode?: string };
    redTelemetry: boolean;
    redDetail: { item: RdRedItem & { manifest: RdRedPackage }; comments: unknown[]; metrics: unknown } | null;
    redStatus: string;
    redManagers: RdRedManager[];
    modelProfiles: RdModelBinding[];
    executionProfile: 'observation' | 'controlled-validation' | 'intrusive-lab';
    labAuthorized: boolean;
    cleanupAuthorized: boolean;
    approvedCapabilities: string[];
    capabilities: string;
    pocJson: string;
    maxLoops: number;
    goal: string;
    language: 'ko' | 'en';
    scenarioEditing: boolean;
    scenarioPicked: boolean;
    chatMessages: Array<{ role: 'user' | 'assistant' | 'system' | 'evidence' | 'execution'; text: string; at: string }>;
    chatDraft: string;
    scanConfigured: boolean;
    scanModal: boolean;
    scanModalScroll: number;
    workflowSteps: Array<{ id: string; role: 'think' | 'act' | 'verify'; agentId: number; label: string; instruction?: string; enabled?: boolean }>;
    runSessions: RdRunSession[];
    scanTabs: RdScanTab[];
    activeScanTabId: string | null;
    runningScanTabId: string | null;
    approvalMode: 'ask' | 'bypass';
    entryMode: 'recon' | 'scenario';
    pendingExecution: RdScanExecutionEvent | null;
    hfSearchQuery: string;
    hfDateFilter: 'all' | '7d' | '30d' | '365d';
    hfSort: 'trending' | 'downloads' | 'likes' | 'newest';
    hfModels: RdHfModel[];
    chatTaskMenuOpen: boolean;
}

interface RdScanTab {
    id: string;
    title: string;
    target: string;
    scope: string;
    targetCategory: 'web' | 'api' | 'android' | 'ios' | 'source';
    scenarioId: string;
    scenarioTitle: string;
    executionProfile: 'observation' | 'controlled-validation' | 'intrusive-lab';
    approvalMode: 'ask' | 'bypass';
    entryMode: 'recon' | 'scenario';
    status: 'waiting' | 'running' | 'completed' | 'failed';
    authorized: boolean;
    maxLoops: number;
    goal: string;
    language: 'ko' | 'en';
    workflowSteps: Array<{ id: string; role: 'think' | 'act' | 'verify'; agentId: number; label: string; instruction?: string; enabled?: boolean }>;
    messages: Array<{ role: 'user' | 'assistant' | 'system' | 'evidence' | 'execution'; text: string; at: string }>;
    draft: string;
}

const state: AppState = {
    nav: 0,
    scenarios: [],
    scenarioIndex: 0,
    scenarioOpen: false,
    authorized: true,
    gguf: '',
    target: 'https://dokebi.org',
    scope: 'dokebi.org',
    targetCategory: 'web',
    running: false,
    agents: [
        {
            id: 1, name: '정찰 에이전트', role: 'reconnaissance',
            systemPrompt: 'Map the approved target, identify a bounded set of testable security observations, and hand verified context to the next workflow step.',
            safetyPolicy: 'Use reconnaissance only within the approved scope. Prefer read-only observation and never attempt persistence, evasion, credential access, or destructive validation.',
            model: 'local GGUF', enabled: true,
        },
        {
            id: 2, name: '검증 에이전트', role: 'independent verifier',
            systemPrompt: 'Independently verify claims using supplied evidence and distinguish verified facts, candidates, unsupported claims, and blocked checks.',
            safetyPolicy: 'Do not expand scope or request actions outside the approved execution profile. Treat a claim as verified only when the evidence directly supports it.',
            model: 'local GGUF', enabled: true,
        },
    ],
    selectedAgent: 0,
    nextAgentId: 3,
    agentMenu: null,
    theme: 'dark',
    lastReportDir: '',
    lastFindings: [],
    lastOutput: '',
    lastRunId: '',
    redItems: [],
    redInstalled: [],
    redAuth: { connected: false },
    redTelemetry: false,
    redDetail: null,
    redStatus: '',
    redManagers: [],
    modelProfiles: [],
    executionProfile: 'observation',
    labAuthorized: false,
    cleanupAuthorized: false,
    approvedCapabilities: [],
    capabilities: '',
    pocJson: '',
    maxLoops: 2,
    goal: '',
    language: 'ko',
    scenarioEditing: false,
    scenarioPicked: false,
    chatMessages: [],
    chatDraft: '',
    scanConfigured: false,
    scanModal: false,
    scanModalScroll: 0,
    workflowSteps: [
        { id: 'step-think', role: 'think', agentId: 1, label: 'Plan / Think', instruction: 'Identify the next bounded evidence gap. Do not claim facts.', enabled: true },
        { id: 'step-act', role: 'act', agentId: 1, label: 'Act / Execute', instruction: 'Select at most one registered tool, execute it only within the approved profile, and return structured evidence.', enabled: true },
        { id: 'step-verify', role: 'verify', agentId: 2, label: 'Verify / Evidence', instruction: 'Classify the goal exactly as MET, NOT_MET, or BLOCKED from the supplied evidence.', enabled: true },
    ],
    runSessions: [],
    scanTabs: [],
    activeScanTabId: null,
    runningScanTabId: null,
    approvalMode: 'ask',
    entryMode: 'recon',
    pendingExecution: null,
    hfSearchQuery: '',
    hfDateFilter: 'all',
    hfSort: 'trending',
    hfModels: [],
    chatTaskMenuOpen: false,
};

// ---------------- helpers ----------------

function h<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
}

function $(sel: string): HTMLElement | null { return document.querySelector(sel); }

function fmtBytes(n?: number): string {
    if (n === undefined || n === null) return '?';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

const I18N = {
    ko: {
        scan: '스캔', models: '모델', reports: '보고서', market: '마켓', settings: '설정',
        run: '▶ 실행', stop: '■ 중지', waiting: '대기 중', running: '실행 중',
        scanSettings: '스캔 설정', scenario: '시나리오', targetUrl: '대상 URL', scope: '허용 범위',
        agents: '에이전트', add: '추가', remove: '제거', save: '저장', authorized: '승인된 보안 테스트임 (authorized)',
        goal: '침투 테스트 목표', loops: 'Think · Act · Verify Loop 횟수',
        language: '언어', safety: '안전 정책', provider: 'Provider 종류',
    },
    en: {
        scan: 'Scan', models: 'Models', reports: 'Reports', market: 'Marketplace', settings: 'Settings',
        run: '▶ Run', stop: '■ Stop', waiting: 'Idle', running: 'Running',
        scanSettings: 'Scan settings', scenario: 'Scenario', targetUrl: 'Target URL', scope: 'Allowed scope',
        agents: 'Agents', add: 'Add', remove: 'Remove', save: 'Save', authorized: 'Authorized security test (authorized)',
        goal: 'Security test goal', loops: 'Think · Act · Verify loops',
        language: 'Language', safety: 'Safety policy', provider: 'Provider type',
    },
} as const;

function t(key: keyof typeof I18N.ko): string {
    return I18N[state.language][key];
}

function defaultModelBindings(): Record<'think' | 'act' | 'verify', RdModelBinding> {
    const current = state.modelProfiles[0] || {
        id: 'legacy-current',
        label: state.gguf ? '현재 GGUF' : '미설정 모델',
        kind: 'hf-gguf' as const,
        ggufPath: state.gguf,
    };
    return { think: current, act: current, verify: current };
}

function ensureAgentModels(agent: RdAgent) {
    agent.models = agent.models || defaultModelBindings();
    return agent.models;
}

function runtimeAgents() {
    return state.agents.filter((agent) => agent.enabled).map((agent) => ({
        id: agent.id,
        name: agent.name,
        role: agent.role,
        systemPrompt: agent.systemPrompt || DEFAULT_AGENT_SYSTEM_PROMPT,
        safetyPolicy: agent.safetyPolicy || DEFAULT_AGENT_SAFETY_POLICY,
        enabled: agent.enabled,
        models: ensureAgentModels(agent),
        maxLoops: agent.maxLoops || state.maxLoops,
        goal: state.goal,
        language: agent.language || state.language,
        targetCategory: agent.targetCategory || state.targetCategory,
    }));
}

function activeScanTab() {
    return state.scanTabs.find((tab) => tab.id === state.activeScanTabId) || null;
}

function saveActiveScanTab() {
    const tab = activeScanTab();
    if (!tab) return;
    const scenario = currentScenario();
    tab.target = state.target;
    tab.scope = state.scope;
    tab.targetCategory = state.targetCategory;
    tab.scenarioId = scenario?.id || tab.scenarioId;
    tab.scenarioTitle = scenario?.title || tab.scenarioTitle;
    tab.executionProfile = state.executionProfile;
    tab.approvalMode = state.approvalMode;
    tab.entryMode = state.entryMode;
    tab.authorized = state.authorized;
    tab.maxLoops = state.maxLoops;
    tab.goal = state.goal;
    tab.language = state.language;
    tab.workflowSteps = state.workflowSteps.map((step) => ({ ...step }));
    tab.messages = state.chatMessages;
    tab.draft = state.chatDraft;
}

function activateScanTab(id: string) {
    saveActiveScanTab();
    const tab = state.scanTabs.find((entry) => entry.id === id);
    if (!tab) return;
    state.activeScanTabId = tab.id;
    state.scanConfigured = true;
    state.target = tab.target;
    state.scope = tab.scope;
    state.targetCategory = tab.targetCategory;
    state.executionProfile = tab.executionProfile;
    state.approvalMode = tab.approvalMode;
    state.entryMode = tab.entryMode;
    state.authorized = tab.authorized;
    state.maxLoops = tab.maxLoops;
    state.goal = tab.goal;
    state.language = tab.language;
    state.workflowSteps = tab.workflowSteps.map((step) => ({ ...step }));
    state.chatMessages = tab.messages;
    state.chatDraft = tab.draft;
    state.scenarioIndex = Math.max(0, state.scenarios.findIndex((scenario) => scenario.id === tab.scenarioId));
    state.scenarioPicked = state.scenarioIndex >= 0 && Boolean(state.scenarios[state.scenarioIndex]);
    renderWorkspaceChrome();
    renderContent();
    renderAgents();
}

function closeScanTab(id: string) {
    const closingIndex = state.scanTabs.findIndex((tab) => tab.id === id);
    if (closingIndex < 0) return;
    state.scanTabs.splice(closingIndex, 1);
    if (state.activeScanTabId === id) {
        const next = state.scanTabs[Math.min(closingIndex, state.scanTabs.length - 1)];
        state.activeScanTabId = null;
        state.scanConfigured = Boolean(next);
        if (next) activateScanTab(next.id);
        else {
            state.chatMessages = [];
            state.chatDraft = '';
            renderContent();
        }
    } else renderWorkspaceChrome();
}

function impactLabel(profile: RdScanTab['executionProfile']) {
    if (profile === 'intrusive-lab') return state.language === 'ko' ? '파괴 / 침투 Lab' : 'Intrusive Lab';
    if (profile === 'controlled-validation') return state.language === 'ko' ? '제어 검증' : 'Controlled validation';
    return state.language === 'ko' ? '비파괴' : 'Non-destructive';
}

function statusLabel(status: RdScanTab['status']) {
    const labels = state.language === 'ko'
        ? { waiting: '대기', running: '실행 중', completed: '완료', failed: '실패' }
        : { waiting: 'Waiting', running: 'Running', completed: 'Completed', failed: 'Failed' };
    return labels[status];
}

function renderWorkspaceChrome() {
    const tabs = $('#workspaceTabs');
    const context = $('#workspaceContext');
    if (!tabs || !context) return;
    const title = $('.window-title');
    const active = activeScanTab();
    if (title) {
        title.textContent = active
            ? `${active.title} — Red Dokebi`
            : 'Red Dokebi — 레드 도깨비';
    }
    const chatShortcut = $('#runningChatShortcut') as HTMLButtonElement | null;
    if (chatShortcut) {
        const running = state.scanTabs.find((tab) => tab.status === 'running');
        chatShortcut.classList.toggle('running', Boolean(running));
        chatShortcut.title = running
            ? `${state.language === 'ko' ? '실행 중인 채팅 열기' : 'Open running chat'} · ${state.scanTabs.length}`
            : `${state.language === 'ko' ? '채팅 작업' : 'Chat workspaces'} · ${state.scanTabs.length}`;
        const count = $('#chatShortcutCount');
        if (count) count.textContent = String(state.scanTabs.length);
    }
    renderChatTaskMenu();
    tabs.replaceChildren();
    context.replaceChildren();
    if (!state.scanTabs.length) {
        tabs.appendChild(h('span', 'workspace-tabs-empty', state.language === 'ko' ? '채팅 작업 없음' : 'No chat workspace'));
        return;
    }
    for (const tab of state.scanTabs) {
        const button = h('button', 'workspace-tab' + (tab.id === state.activeScanTabId ? ' active' : ''));
        button.type = 'button';
        button.addEventListener('click', () => activateScanTab(tab.id));
        button.appendChild(h('span', 'workspace-tab-status', statusLabel(tab.status)));
        button.appendChild(h('span', 'workspace-tab-title', tab.title));
        const close = h('span', 'workspace-tab-close', '×');
        close.title = state.language === 'ko' ? '채팅 작업 닫기' : 'Close workspace';
        close.addEventListener('click', (event) => {
            event.stopPropagation();
            closeScanTab(tab.id);
        });
        button.appendChild(close);
        tabs.appendChild(button);
    }
    if (!active) return;
    context.appendChild(h('span', `workspace-state ${active.status}`, statusLabel(active.status)));
    context.appendChild(h('span', 'workspace-context-separator', '·'));
    context.appendChild(h('span', undefined, impactLabel(active.executionProfile)));
    context.appendChild(h('span', 'workspace-context-separator', '·'));
    context.appendChild(h('span', undefined, active.entryMode === 'recon'
        ? (state.language === 'ko' ? '정찰부터' : 'Recon first')
        : (state.language === 'ko' ? '시나리오 바로' : 'Scenario first')));
    context.appendChild(h('span', 'workspace-context-separator', '·'));
    context.appendChild(h('span', undefined, `${active.approvalMode.toUpperCase()} Execute`));
    context.appendChild(h('span', 'workspace-context-separator', '·'));
    context.appendChild(h('span', undefined, `${active.targetCategory.toUpperCase()} ${active.target || active.scope}`));
    context.appendChild(h('span', 'workspace-context-separator', '·'));
    context.appendChild(h('span', undefined, active.scenarioTitle));
}

function renderChatTaskMenu() {
    const menu = $('#chatTaskMenu');
    const toggle = $('#chatTaskMenuToggle');
    if (!menu || !toggle) return;
    menu.hidden = !state.chatTaskMenuOpen;
    toggle.classList.toggle('active', state.chatTaskMenuOpen);
    toggle.setAttribute('aria-expanded', String(state.chatTaskMenuOpen));
    menu.replaceChildren();
    menu.appendChild(h('div', 'chat-task-menu-title', 'Tasks'));
    if (!state.scanTabs.length) {
        menu.appendChild(h('div', 'chat-task-menu-empty',
            state.language === 'ko' ? '채팅 작업이 없습니다' : 'No chat tasks'));
    }
    for (const tab of state.scanTabs) {
        const item = h('button', 'chat-task-menu-item' + (tab.id === state.activeScanTabId ? ' active' : ''));
        item.type = 'button';
        item.appendChild(h('span', `chat-task-menu-state ${tab.status}`, ''));
        const copy = h('span', 'chat-task-menu-copy');
        copy.appendChild(h('strong', undefined, tab.title));
        copy.appendChild(h('span', undefined, `${statusLabel(tab.status)} · ${impactLabel(tab.executionProfile)}`));
        item.appendChild(copy);
        item.addEventListener('click', (event) => {
            event.stopPropagation();
            state.chatTaskMenuOpen = false;
            setNav(0);
            activateScanTab(tab.id);
        });
        menu.appendChild(item);
    }
    const newTask = h('button', 'chat-task-menu-new', '+ New Task');
    newTask.type = 'button';
    newTask.addEventListener('click', (event) => {
        event.stopPropagation();
        state.chatTaskMenuOpen = false;
        state.scenarioPicked = false;
        state.scenarioIndex = -1;
        state.scanModal = true;
        setNav(0);
        renderContent();
        renderChatTaskMenu();
    });
    menu.appendChild(newTask);
}

function hasRunnableModel(agent: RdAgent) {
    const models = ensureAgentModels(agent);
    return (['think', 'act', 'verify'] as const).every((role) => {
        const model = models[role];
        return model.kind === 'hf-gguf' ? Boolean(model.ggufPath) : Boolean(model.baseUrl && model.model && model.hasToken !== false);
    });
}

function sevClass(sev?: string): string {
    const s = (sev ?? '').toLowerCase();
    if (s.includes('critical')) return 'sev-critical';
    if (s.includes('high')) return 'sev-high';
    if (s.includes('medium')) return 'sev-medium';
    return 'sev-low';
}

// ---------------- logging ----------------

function log(line: string) {
    const el = $('#log') as HTMLTextAreaElement | null;
    if (el) {
        el.value += (el.value ? '\n' : '') + line;
        el.scrollTop = el.scrollHeight;
        return;
    }
    if (state.scanTabs.length) appendAgentMessage('system', line);
}

function appendAgentMessage(role: 'user' | 'assistant' | 'system' | 'evidence' | 'execution', text: string, tabId = state.activeScanTabId) {
    const tab = state.scanTabs.find((entry) => entry.id === tabId) || null;
    if (tab) {
        tab.messages.push({ role, text, at: new Date().toISOString() });
        if (tab.messages.length > 200) tab.messages.shift();
        if (tab.id === state.activeScanTabId) state.chatMessages = tab.messages;
    } else {
        state.chatMessages.push({ role, text, at: new Date().toISOString() });
        if (state.chatMessages.length > 200) state.chatMessages.shift();
    }
    renderAgents();
    if (state.nav === 0 && tab?.id === state.activeScanTabId) renderContent();
}

// ---------------- nav ----------------

function setNav(n: number) {
    state.nav = n;
    state.agentMenu = null;
    document.querySelectorAll('.nav-item').forEach((el) => {
        el.classList.toggle('active', Number((el as HTMLElement).dataset.nav) === n);
    });
    renderContent();
}

// ---------------- content rendering ----------------

function renderContent() {
    const content = $('#content');
    if (!content) return;
    const previousScroll = content.scrollTop;
    content.replaceChildren();
    if (state.nav === 0) renderScan(content);
    else if (state.nav === 1) renderModels(content);
    else if (state.nav === 2) renderReports(content);
    else if (state.nav === 3) renderMarketplace(content);
    else renderSettings(content);
    renderWorkspaceChrome();
    queueMicrotask(() => {
        content.scrollTop = previousScroll;
    });
}

// ---- scan page ----

function renderScenarioEditor(container: HTMLElement, scenario: RdScenario) {
    const editor = h('div', 'scenario-editor');
    editor.appendChild(h('h4', undefined, state.language === 'ko' ? '로컬 시나리오 편집' : 'Local scenario editor'));
    editor.appendChild(h('div', 'kv', state.language === 'ko'
        ? '편집 내용은 사용자 데이터에 저장되며 다음 실행과 게시 패키지에 적용됩니다.'
        : 'Edits are stored in user data and applied to future runs and published packages.'));
    const editable = { ...scenario, look_for: [...scenario.look_for], false_positives: [...scenario.false_positives] };
    const addField = (label: string, key: 'title' | 'summary' | 'description' | 'category' | 'check' | 'interpretation' | 'remediation' | 'notes') => {
        const field = h('div', 'field');
        field.appendChild(h('label', undefined, label));
        const input = h('textarea');
        input.value = String(editable[key] || '');
        input.style.minHeight = key === 'description' || key === 'notes' ? '72px' : '44px';
        input.addEventListener('input', () => { editable[key] = input.value; });
        field.appendChild(input);
        editor.appendChild(field);
    };
    addField(state.language === 'ko' ? '제목' : 'Title', 'title');
    addField(state.language === 'ko' ? '요약' : 'Summary', 'summary');
    addField(state.language === 'ko' ? '설명 / AI 목표 문맥' : 'Description / AI goal context', 'description');
    addField(state.language === 'ko' ? '분야' : 'Category', 'category');
    addField('Check', 'check');
    addField(state.language === 'ko' ? '판정 기준' : 'Interpretation', 'interpretation');
    addField(state.language === 'ko' ? '수정 권고' : 'Remediation', 'remediation');
    addField(state.language === 'ko' ? '메모 / PoC 연결 설명' : 'Notes / PoC notes', 'notes');

    const actions = h('div', 'row');
    const save = h('button', 'btn btn-primary', state.language === 'ko' ? '저장' : 'Save');
    save.type = 'button';
    save.addEventListener('click', async () => {
        const result = await api.saveScenario(editable);
        if (!result.ok) {
            log((state.language === 'ko' ? '시나리오 저장 실패: ' : 'Scenario save failed: ') + (result.error || ''));
            return;
        }
        state.scenarios[state.scenarioIndex] = editable;
        state.scenarioEditing = false;
        const scenarios = await api.scenarios();
        state.scenarios = scenarios.scenarios || state.scenarios;
        renderContent();
    });
    const cancel = h('button', 'btn', state.language === 'ko' ? '취소' : 'Cancel');
    cancel.type = 'button';
    cancel.addEventListener('click', () => { state.scenarioEditing = false; renderContent(); });
    actions.appendChild(save);
    actions.appendChild(cancel);
    editor.appendChild(actions);
    container.appendChild(editor);
}

function renderScanSetupForm(content: HTMLElement) {
    const card = h('div', 'card');
    card.appendChild(h('h3', undefined, t('scanSettings')));
    const profileSummary = h('div', 'kv profile-summary',
        state.executionProfile === 'intrusive-lab'
            ? (state.language === 'ko' ? '현재: 파괴/침투 Lab · 격리 sandbox + 명시 capability + cleanup 필수' : 'Current: destructive/intrusive Lab · isolated sandbox + explicit capabilities + cleanup required')
            : state.executionProfile === 'controlled-validation'
                ? (state.language === 'ko' ? '현재: 제어 검증 · 승인된 POST/PUT/PATCH와 자동 복구' : 'Current: controlled validation · approved POST/PUT/PATCH with cleanup')
                : (state.language === 'ko' ? '현재: 비파괴 · GET/HEAD/OPTIONS·상태 변경 없음' : 'Current: non-destructive · GET/HEAD/OPTIONS · no state change'));
    card.appendChild(profileSummary);
    const impact = h('div', 'field');
    impact.appendChild(h('label', undefined, state.language === 'ko' ? '영향도 / 승인 모드' : 'Impact / approval mode'));
    const options = h('div', 'impact-options');
    for (const [value, title, detail] of [
        ['observation', state.language === 'ko' ? '비파괴' : 'Non-destructive', state.language === 'ko' ? 'GET / HEAD / OPTIONS · 상태 변경 없음' : 'GET / HEAD / OPTIONS · no state change'],
        ['controlled-validation', state.language === 'ko' ? '제어 검증' : 'Controlled validation', state.language === 'ko' ? 'POST / PUT / PATCH · cleanup 필수' : 'POST / PUT / PATCH · cleanup required'],
        ['intrusive-lab', state.language === 'ko' ? '파괴 / 침투 Lab' : 'Destructive / Intrusive Lab', state.language === 'ko' ? 'DELETE / exploit · 격리 sandbox와 서면 승인' : 'DELETE / exploit · isolated sandbox and written approval'],
    ] as const) {
        const choice = h('label', 'impact-option' + (state.executionProfile === value ? ' selected' : ''));
        const radio = h('input');
        radio.type = 'radio';
        radio.name = 'scan-impact';
        radio.checked = state.executionProfile === value;
        radio.addEventListener('change', () => {
            state.executionProfile = value;
            state.authorized = true;
            if (value === 'observation') {
                state.labAuthorized = false;
                state.cleanupAuthorized = false;
            }
            updateExecutionProfilePill();
            renderContent();
        });
        const copy = h('div');
        copy.appendChild(h('strong', undefined, title));
        copy.appendChild(h('span', undefined, detail));
        choice.appendChild(radio);
        choice.appendChild(copy);
        options.appendChild(choice);
    }
    impact.appendChild(options);
    card.appendChild(impact);
    const entryModeField = h('div', 'field');
    entryModeField.appendChild(h('label', undefined, state.language === 'ko' ? '진입 흐름' : 'Entry flow'));
    const entryModes = h('div', 'entry-mode-options');
    for (const [value, title, detail] of [
        ['recon', state.language === 'ko' ? '정찰부터' : 'Recon first', state.language === 'ko' ? '정찰 Agent가 범위를 탐색한 뒤 Execute · Verify' : 'Reconnaissance Agent gathers bounded context before Execute · Verify'],
        ['scenario', state.language === 'ko' ? '시나리오 바로 실행' : 'Scenario directly', state.language === 'ko' ? '넓은 정찰 없이 선택한 시나리오에서 Act · Verify 시작' : 'Start Act · Verify from the selected scenario without broad recon'],
    ] as const) {
        const option = h('label', 'impact-option' + (state.entryMode === value ? ' selected' : ''));
        const radio = h('input');
        radio.type = 'radio';
        radio.name = 'scan-entry-mode';
        radio.checked = state.entryMode === value;
        radio.addEventListener('change', () => {
            state.entryMode = value;
            state.workflowSteps = value === 'recon'
                ? [
                    { id: 'step-think', role: 'think', agentId: state.agents[0]?.id || 1, label: 'Recon / Think' },
                    { id: 'step-act', role: 'act', agentId: state.agents[0]?.id || 1, label: 'Act / Execute' },
                    { id: 'step-verify', role: 'verify', agentId: state.agents[1]?.id || state.agents[0]?.id || 1, label: 'Verify / Evidence' },
                ]
                : [
                    { id: 'step-act', role: 'act', agentId: state.agents[0]?.id || 1, label: 'Act / Execute' },
                    { id: 'step-verify', role: 'verify', agentId: state.agents[1]?.id || state.agents[0]?.id || 1, label: 'Verify / Evidence' },
                ];
            renderContent();
        });
        const copy = h('div');
        copy.appendChild(h('strong', undefined, title));
        copy.appendChild(h('span', undefined, detail));
        option.appendChild(radio);
        option.appendChild(copy);
        entryModes.appendChild(option);
    }
    entryModeField.appendChild(entryModes);
    card.appendChild(entryModeField);
    const selectedAgent = state.selectedAgent >= 0 ? state.agents[state.selectedAgent] : undefined;
    const selectedModels = selectedAgent ? ensureAgentModels(selectedAgent) : undefined;
    const agentSummary = h('div', 'kv profile-summary',
        selectedAgent && selectedModels
            ? `${state.language === 'ko' ? 'Agent' : 'Agent'} ${selectedAgent.name} · Think:${selectedModels.think.label} · Act:${selectedModels.act.label} · Verify:${selectedModels.verify.label} · Loop:${selectedAgent.maxLoops || state.maxLoops}`
            : (state.language === 'ko' ? 'Agent를 선택하고 설정해야 실행할 수 있습니다.' : 'Select and configure an agent before running.'));
    card.appendChild(agentSummary);

    const categoryField = h('div', 'field');
    categoryField.appendChild(h('label', undefined, state.language === 'ko' ? '대상 카테고리' : 'Target category'));
    const category = h('select');
    for (const [value, label] of [
        ['web', 'Web'], ['api', 'API'], ['android', 'Android APK / package'], ['ios', 'iOS IPA / bundle'], ['source', 'Source Code'],
    ] as const) {
        const option = h('option', undefined, label);
        option.value = value;
        option.selected = state.targetCategory === value;
        category.appendChild(option);
    }
    category.addEventListener('change', () => {
        state.targetCategory = category.value as typeof state.targetCategory;
        if (selectedAgent) {
            selectedAgent.targetCategory = state.targetCategory;
            void api.saveAgentProfiles(runtimeAgents());
        }
        if (state.targetCategory === 'web' || state.targetCategory === 'api') {
            state.target = state.targetCategory === 'web' ? 'https://dokebi.org' : 'https://api.example.test';
            state.scope = state.targetCategory === 'web' ? 'dokebi.org' : 'api.example.test';
        } else {
            state.target = '';
            state.scope = '';
        }
        state.scenarioPicked = false;
        state.scenarioIndex = -1;
        state.scenarioOpen = false;
        renderContent();
    });
    categoryField.appendChild(category);
    card.appendChild(categoryField);

    // scenario dropdown (custom, no native combo)
    const scenField = h('div', 'field');
    scenField.appendChild(h('label', undefined, t('scenario')));
    const dd = h('div', 'dropdown');
    const trigger = h('button', 'dd-trigger');
    trigger.id = 'scenarioField';
    trigger.type = 'button';
    const cur = currentScenario();
    trigger.appendChild(h('span', undefined, state.scenarioPicked && cur
        ? `${cur.id} — ${cur.title}`
        : state.language === 'ko' ? '시나리오를 선택하세요' : 'Select a scenario'));
    trigger.appendChild(h('span', undefined, '▾'));
    trigger.addEventListener('click', (e) => {
        e.stopPropagation();
        state.scenarioOpen = !state.scenarioOpen;
        renderContent();
    });
    dd.appendChild(trigger);

    if (state.scenarioOpen) {
        const list = h('div', 'dd-list');
        list.id = 'scenarioList';
        const eligible = state.scenarios
            .map((scenario, index) => ({ scenario, index }))
            .filter(({ scenario }) => {
                const text = `${scenario.category} ${scenario.tags.join(' ')}`.toLowerCase();
                if (state.targetCategory === 'web' || state.targetCategory === 'api') {
                    return !text.includes('mobile') && !text.includes('source') && !text.includes('android') && !text.includes('ios');
                }
                if (state.targetCategory === 'source') return text.includes('source') || text.includes('code') || text.includes('sast') || scenario.check === 'scope';
                return text.includes(state.targetCategory) || text.includes('mobile') || scenario.check === 'scope';
            });
        if (eligible.length === 0) {
            list.appendChild(h('div', 'opt', state.language === 'ko' ? '해당 카테고리 시나리오 없음 · 직접 작성 가능' : 'No scenario for this category · create one'));
        }
        eligible.forEach(({ scenario: s, index: i }) => {
            const opt = h('button', 'opt' + (i === state.scenarioIndex ? ' sel' : ''), `${s.id} — ${s.title}`);
            opt.type = 'button';
            opt.addEventListener('click', (e) => {
                e.stopPropagation();
                state.scenarioIndex = i;
                state.scenarioPicked = true;
                state.scenarioOpen = false;
                renderContent();
                log(s.brief);
            });
            list.appendChild(opt);
        });
        dd.appendChild(list);
    }
    scenField.appendChild(dd);
    const editScenario = h('button', 'btn', state.language === 'ko' ? '시나리오 편집' : 'Edit scenario');
    editScenario.type = 'button';
    editScenario.style.marginTop = '8px';
    editScenario.disabled = !state.scenarioPicked || !cur;
    editScenario.addEventListener('click', () => {
        state.scenarioEditing = !state.scenarioEditing;
        renderContent();
    });
    scenField.appendChild(editScenario);
    const createScenario = h('button', 'btn', state.language === 'ko' ? '+ 시나리오 직접 작성' : '+ Create scenario');
    createScenario.type = 'button';
    createScenario.style.marginTop = '8px';
    createScenario.style.marginLeft = '6px';
    createScenario.addEventListener('click', () => {
        const timestamp = Date.now().toString().slice(-6);
        const draft: RdScenario = {
            id: `${state.targetCategory.toUpperCase()}-${timestamp}`,
            title: state.language === 'ko' ? '새 보안 테스트 시나리오' : 'New security test scenario',
            summary: '',
            description: state.goal,
            why_it_matters: '',
            category: state.targetCategory,
            check: state.targetCategory === 'source' ? 'scope' : state.targetCategory === 'android' || state.targetCategory === 'ios' ? 'scope' : 'headers',
            interpretation: '',
            remediation: '',
            notes: '',
            brief: '',
            enabled: true,
            non_destructive: state.executionProfile === 'observation',
            look_for: [],
            false_positives: [],
            keywords: [state.targetCategory],
            tags: [state.targetCategory],
        };
        state.scenarios.push(draft);
        state.scenarioIndex = state.scenarios.length - 1;
        state.scenarioPicked = true;
        state.scenarioEditing = true;
        renderContent();
    });
    scenField.appendChild(createScenario);
    card.appendChild(scenField);
    if (state.scenarioEditing && cur) renderScenarioEditor(card, cur);

    // target URL
    const tField = h('div', 'field');
    tField.appendChild(h('label', undefined, state.targetCategory === 'source'
        ? (state.language === 'ko' ? '소스 코드 경로' : 'Source root')
        : state.targetCategory === 'android' || state.targetCategory === 'ios'
            ? (state.language === 'ko' ? '앱 파일 또는 패키지' : 'App artifact or package')
            : t('targetUrl')));
    const tInput = h('input');
    tInput.type = 'text';
    tInput.id = 'targetInput';
    tInput.value = state.target;
    tInput.placeholder = state.targetCategory === 'source'
        ? 'C:\\workspace\\project'
        : state.targetCategory === 'android'
            ? 'C:\\lab\\app.apk 또는 com.example.lab'
            : state.targetCategory === 'ios'
                ? '/Users/me/Lab.ipa 또는 com.example.lab'
                : 'https://dokebi.org';
    tInput.addEventListener('input', () => (state.target = tInput.value));
    tField.appendChild(tInput);
    card.appendChild(tField);

    // scope
    const sField = h('div', 'field');
    sField.appendChild(h('label', undefined, t('scope')));
    const sInput = h('input');
    sInput.type = 'text';
    sInput.id = 'scopeInput';
    sInput.value = state.scope;
    sInput.placeholder = state.targetCategory === 'source' || state.targetCategory === 'android' || state.targetCategory === 'ios'
        ? (state.language === 'ko' ? '허용된 로컬 경로 또는 package prefix' : 'allowed local path or package prefix')
        : 'dokebi.org';
    sInput.addEventListener('input', () => (state.scope = sInput.value));
    sField.appendChild(sInput);
    card.appendChild(sField);

    // GGUF model
    const gField = h('div', 'field');
    gField.appendChild(h('label', undefined, 'GGUF 모델'));
    const gRow = h('div', 'row');
    const gInput = h('input');
    gInput.type = 'text';
    gInput.id = 'ggufInput';
    gInput.readOnly = true;
    gInput.value = state.gguf;
    gInput.placeholder = '.gguf 파일 선택 (GGUF-only · 로컬 추론 · API 없음)';
    const pickBtn = h('button', 'btn', '찾아보기');
    pickBtn.type = 'button';
    pickBtn.id = 'pickModel';
    pickBtn.addEventListener('click', async () => {
        const p = await api.pickGguf();
        if (p) { state.gguf = p; renderContent(); }
    });
    gRow.appendChild(gInput);
    gRow.appendChild(pickBtn);
    gField.appendChild(gRow);
    card.appendChild(gField);

    content.appendChild(card);

}

function renderScan(content: HTMLElement) {
    const header = h('div', 'scan-workspace-head');
    header.appendChild(h('div', 'scan-workspace-title', state.language === 'ko' ? '실행 작업' : 'Scan workspaces'));
    const newScan = h('button', 'btn btn-primary', state.language === 'ko' ? '+ 새 스캔' : '+ New scan');
    newScan.type = 'button';
    newScan.addEventListener('click', () => { state.scanModal = true; renderContent(); });
    header.appendChild(newScan);
    content.appendChild(header);

    if (!state.scanTabs.length) {
        const empty = h('div', 'card scan-empty-state');
        empty.appendChild(h('h3', undefined, state.language === 'ko' ? '아직 실행 작업이 없습니다' : 'No scan workspace yet'));
        empty.appendChild(h('div', 'kv', state.language === 'ko'
            ? '새 스캔에서 대상 카테고리, 승인 수준, 시나리오, Agent workflow를 구성하면 중앙 채팅 작업 탭이 생성됩니다.'
            : 'Create a scan to configure target category, approval profile, scenario, and Agent workflow before opening the chat workspace.'));
        const start = h('button', 'btn btn-primary', state.language === 'ko' ? '새 스캔 구성' : 'Configure new scan');
        start.type = 'button';
        start.addEventListener('click', () => { state.scanModal = true; renderContent(); });
        empty.appendChild(start);
        content.appendChild(empty);
    } else {
        const activeTab = activeScanTab();
        const active = h('div', 'scan-chat-workspace');
        const activeHeader = h('div', 'scan-chat-head');
        activeHeader.appendChild(h('strong', undefined, activeTab?.title || `${state.targetCategory.toUpperCase()} · ${currentScenario()?.title || (state.language === 'ko' ? '시나리오 없음' : 'No scenario')}`));
        activeHeader.appendChild(h('span', 'badge', `${activeTab ? statusLabel(activeTab.status) : t('waiting')} · ${state.maxLoops} loop · ${impactLabel(state.executionProfile)}`));
        active.appendChild(activeHeader);
        const timeline = h('div', 'scan-chat-timeline');
        if (!state.chatMessages.length) timeline.appendChild(h('div', 'kv', state.language === 'ko'
            ? '목표와 지시를 입력하면 Agent workflow가 계획과 실행 evidence를 단계별로 표시합니다.'
            : 'Enter a goal; the Agent workflow will show plans and execution evidence as a tree.'));
        for (const message of state.chatMessages) {
            const details = h('details', `chat-tree-node ${message.role}`);
            details.open = message.role === 'user' || message.role === 'evidence';
            const summary = h('summary', undefined, `${message.role.toUpperCase()} · ${new Date(message.at).toLocaleTimeString()}`);
            details.appendChild(summary);
            details.appendChild(h('pre', 'chat-tree-body', message.text));
            timeline.appendChild(details);
        }
        if (state.pendingExecution) {
            const approval = h('section', 'execution-approval');
            approval.appendChild(h('div', 'execution-approval-title',
                state.language === 'ko' ? 'Execute 승인 필요' : 'Execute approval required'));
            approval.appendChild(h('pre', 'chat-tree-body',
                `${state.pendingExecution.tool}\n${JSON.stringify(state.pendingExecution.arguments, null, 2)}`));
            const actions = h('div', 'row');
            const reject = h('button', 'btn', state.language === 'ko' ? '거부' : 'Deny');
            reject.type = 'button';
            reject.addEventListener('click', () => void respondToExecution(false));
            const approve = h('button', 'btn btn-primary', state.language === 'ko' ? '실행 승인' : 'Approve execution');
            approve.type = 'button';
            approve.addEventListener('click', () => void respondToExecution(true));
            actions.appendChild(reject);
            actions.appendChild(approve);
            approval.appendChild(actions);
            timeline.appendChild(approval);
        }
        active.appendChild(timeline);
        const composer = h('div', 'scan-chat-composer');
        const input = h('textarea');
        input.placeholder = state.language === 'ko' ? '실행 목표 또는 Agent에게 보낼 지시...' : 'Execution goal or instruction for the Agents...';
        input.value = state.chatDraft;
        input.addEventListener('input', () => {
            state.chatDraft = input.value;
            const tab = activeScanTab();
            if (tab) tab.draft = input.value;
        });
        const send = h('button', 'btn btn-primary', state.language === 'ko' ? '실행 요청' : 'Run request');
        send.type = 'button';
        send.addEventListener('click', () => {
            sendAgentChat();
            void runScan();
        });
        composer.appendChild(input);
        composer.appendChild(send);
        const approvalControl = h('div', 'approval-mode-control');
        approvalControl.appendChild(h('span', 'approval-mode-label',
            state.language === 'ko' ? '위험 액션 실행' : 'Risky action execution'));
        for (const mode of ['ask', 'bypass'] as const) {
            const option = h('label', 'approval-mode-option' + (state.approvalMode === mode ? ' selected' : ''));
            const radio = h('input');
            radio.type = 'radio';
            radio.name = 'approval-mode';
            radio.checked = state.approvalMode === mode;
            radio.addEventListener('change', () => {
                state.approvalMode = mode;
                const tab = activeScanTab();
                if (tab) tab.approvalMode = mode;
                renderContent();
            });
            option.appendChild(radio);
            option.appendChild(h('span', undefined, mode === 'ask'
                ? (state.language === 'ko' ? 'ASK · 실행 전 승인' : 'ASK · approve first')
                : (state.language === 'ko' ? 'BYPASS · 확인 없이 실행' : 'BYPASS · run without prompt')));
            approvalControl.appendChild(option);
        }
        approvalControl.appendChild(h('span', 'approval-mode-note', state.language === 'ko'
            ? 'BYPASS는 ASK만 생략하며 scope · capability · 영향도 제한은 그대로 적용됩니다.'
            : 'BYPASS skips ASK only; scope, capability, and impact controls still apply.'));
        composer.appendChild(approvalControl);
        active.appendChild(composer);
        content.appendChild(active);
    }

    if (state.scanModal) renderScanModal(content);
}

function renderScanModal(content: HTMLElement) {
    const overlay = h('div', 'scan-modal-overlay');
    const modal = h('section', 'scan-modal');
    const head = h('div', 'scan-modal-head');
    head.appendChild(h('h3', undefined, state.language === 'ko' ? '새 스캔 구성' : 'Configure new scan'));
    const close = h('button', 'icon-btn', '×');
    close.type = 'button';
    close.addEventListener('click', () => { state.scanModal = false; state.scanModalScroll = 0; renderContent(); });
    head.appendChild(close);
    modal.appendChild(head);
    const body = h('div', 'scan-modal-body');
    body.scrollTop = state.scanModalScroll;
    body.addEventListener('scroll', () => { state.scanModalScroll = body.scrollTop; });
    renderScanSetupForm(body);
    modal.appendChild(body);
    const footer = h('div', 'scan-modal-foot');
    const start = h('button', 'btn btn-primary', state.language === 'ko' ? '채팅 작업 생성' : 'Create chat workspace');
    start.type = 'button';
    start.addEventListener('click', () => {
        if (!state.scenarioPicked) return;
        const scenario = currentScenario();
        if (!scenario) return;
        const now = new Date();
        const tab: RdScanTab = {
            id: `scan-${now.getTime()}-${Math.random().toString(36).slice(2, 7)}`,
            title: `${scenario.id} · ${scenario.title}`,
            target: state.target,
            scope: state.scope,
            targetCategory: state.targetCategory,
            scenarioId: scenario.id,
            scenarioTitle: scenario.title,
            executionProfile: state.executionProfile,
            approvalMode: state.approvalMode,
            entryMode: state.entryMode,
            status: 'waiting',
            authorized: state.authorized,
            maxLoops: state.maxLoops,
            goal: '',
            language: state.language,
            workflowSteps: state.workflowSteps.map((step) => ({ ...step })),
            messages: [{
                role: 'system',
                text: state.language === 'ko'
                    ? '스캔 작업을 구성했습니다. 목표를 보내면 workflow가 실행됩니다.'
                    : 'Scan workspace configured. Send a goal to start the workflow.',
                at: now.toISOString(),
            }],
            draft: '',
        };
        state.scanTabs.push(tab);
        state.activeScanTabId = tab.id;
        state.chatMessages = tab.messages;
        state.chatDraft = tab.draft;
        state.scanConfigured = true;
        state.scanModal = false;
        state.scanModalScroll = 0;
        renderContent();
    });
    start.disabled = !state.scenarioPicked;
    footer.appendChild(start);
    modal.appendChild(footer);
    overlay.appendChild(modal);
    content.appendChild(overlay);
    queueMicrotask(() => { body.scrollTop = state.scanModalScroll; });
}

// ---- models page ----

function renderModels(content: HTMLElement) {
    const card = h('div', 'card');
    card.appendChild(h('h3', undefined, '모델 · GGUF 전용'));
    card.appendChild(h('div', 'kv', 'GGUF-only · 로컬 추론 · API 없음 · 다운로드한 가중치는 실행하지 않음'));

    const row = h('div', 'row');
    row.style.margin = '12px 0';
    const pickBtn = h('button', 'btn btn-primary', 'GGUF 열기');
    pickBtn.type = 'button';
    pickBtn.addEventListener('click', async () => {
        const p = await api.pickGguf();
        if (p) { state.gguf = p; renderContent(); }
    });
    row.appendChild(pickBtn);
    const infoBtn = h('button', 'btn', '정보');
    infoBtn.type = 'button';
    infoBtn.addEventListener('click', async () => { setModelInfo(await api.modelInfo(state.gguf)); });
    row.appendChild(infoBtn);
    card.appendChild(row);

    const cur = h('div', 'kv mono', state.gguf ? `현재 모델: ${state.gguf}` : '선택된 모델이 없습니다.');
    cur.id = 'modelCurrent';
    card.appendChild(cur);
    const info = h('div', 'kv');
    info.id = 'modelInfo';
    card.appendChild(info);

    // local models
    const local = h('div', 'card');
    local.appendChild(h('h3', undefined, '로컬 GGUF'));
    const localList = h('div', 'hf-results');
    localList.id = 'localModels';
    local.appendChild(localList);
    void refreshLocalModels(localList);

    // HF browser
    const hf = h('div', 'card');
    hf.appendChild(h('h3', undefined, 'Hugging Face GGUF (다운로드 전 크기 확인)'));
    const hfRow = h('div', 'row');
    const hfInput = h('input');
    hfInput.type = 'text';
    hfInput.id = 'hfQuery';
    hfInput.placeholder = '검색 (예: qwen2.5 1.5b gguf)';
    hfInput.value = state.hfSearchQuery;
    hfInput.addEventListener('input', () => { state.hfSearchQuery = hfInput.value; });
    hfInput.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') void hfSearch(hfInput.value);
    });
    const hfBtn = h('button', 'btn', '검색');
    hfBtn.type = 'button';
    hfBtn.addEventListener('click', () => void hfSearch(hfInput.value));
    hfRow.appendChild(hfInput);
    hfRow.appendChild(hfBtn);
    hf.appendChild(hfRow);
    const filters = h('div', 'hf-filters');
    const dateFilter = h('select');
    for (const [value, label] of [
        ['all', '전체 배포일'],
        ['7d', '최근 7일'],
        ['30d', '최근 30일'],
        ['365d', '최근 1년'],
    ] as const) {
        const option = h('option', undefined, label);
        option.value = value;
        option.selected = state.hfDateFilter === value;
        dateFilter.appendChild(option);
    }
    dateFilter.addEventListener('change', () => {
        state.hfDateFilter = dateFilter.value as typeof state.hfDateFilter;
        renderHfModels();
    });
    filters.appendChild(dateFilter);
    const sort = h('select');
    for (const [value, label] of [
        ['trending', '추천 / 인기'],
        ['downloads', '다운로드 많은 순'],
        ['likes', '좋아요 많은 순'],
        ['newest', '최근 배포 순'],
    ] as const) {
        const option = h('option', undefined, label);
        option.value = value;
        option.selected = state.hfSort === value;
        sort.appendChild(option);
    }
    sort.addEventListener('change', () => {
        state.hfSort = sort.value as typeof state.hfSort;
        renderHfModels();
    });
    filters.appendChild(sort);
    hf.appendChild(filters);
    const hfResults = h('div', 'hf-results');
    hfResults.id = 'hfResults';
    hfResults.style.marginTop = '10px';
    hf.appendChild(hfResults);
    if (state.hfModels.length) queueMicrotask(renderHfModels);

    content.appendChild(card);
    content.appendChild(local);
    content.appendChild(hf);
}

function setModelInfo(info: { ok?: boolean; is_gguf?: boolean; size_bytes?: number; error?: string }) {
    const el = $('#modelInfo');
    if (!el) return;
    if (!info.ok) { el.textContent = '오류: ' + (info.error ?? ''); return; }
    el.textContent = `GGUF=${info.is_gguf} · 크기=${fmtBytes(info.size_bytes)}`;
}

async function refreshLocalModels(list: HTMLElement) {
    const res = await api.listLocalModels();
    list.replaceChildren();
    if (!res.models.length) { list.appendChild(h('div', 'kv', '로컬 GGUF 없음')); return; }
    for (const m of res.models) {
        const item = h('div', 'hf-item');
        const top = h('div', 'row');
        top.style.justifyContent = 'space-between';
        top.appendChild(h('div', 'repo mono', m.path));
        top.appendChild(h('span', 'size badge', fmtBytes(m.size)));
        item.appendChild(top);
        const useBtn = h('button', 'btn', '선택');
        useBtn.type = 'button';
        useBtn.addEventListener('click', () => { state.gguf = m.path; renderContent(); });
        item.appendChild(useBtn);
        if (m.deletable) {
            const removeBtn = h('button', 'icon-btn model-delete-btn', '⌫');
            removeBtn.type = 'button';
            removeBtn.title = '다운로드 모델 삭제';
            removeBtn.setAttribute('aria-label', '다운로드 모델 삭제');
            removeBtn.addEventListener('click', async () => {
                if (!window.confirm(`${m.path}\n\n이 다운로드 모델을 삭제할까요?`)) return;
                removeBtn.disabled = true;
                const result = await api.deleteLocalModel(m.path);
                if (!result.ok) {
                    removeBtn.disabled = false;
                    removeBtn.title = result.error || '삭제 실패';
                    return;
                }
                if (state.gguf === m.path) state.gguf = '';
                await refreshLocalModels(list);
            });
            item.appendChild(removeBtn);
        }
        list.appendChild(item);
    }
}

async function hfSearch(query: string) {
    const results = $('#hfResults');
    if (!results) return;
    results.replaceChildren(h('div', 'kv', '검색 중...'));
    const res = await api.hfSearch(query);
    results.replaceChildren();
    if (!res.ok) { state.hfModels = []; results.appendChild(h('div', 'kv', '검색 실패: ' + (res.error ?? ''))); return; }
    state.hfSearchQuery = query;
    state.hfModels = res.models;
    renderHfModels();
}

function renderHfModels() {
    const results = $('#hfResults');
    if (!results) return;
    const cutoffDays = state.hfDateFilter === 'all' ? null : Number(state.hfDateFilter.replace('d', ''));
    const cutoff = cutoffDays === null ? 0 : Date.now() - cutoffDays * 86_400_000;
    const models = state.hfModels
        .filter((model) => {
            if (cutoff === 0) return true;
            const published = Date.parse(model.lastModified || model.createdAt || '');
            return Number.isFinite(published) && published >= cutoff;
        })
        .sort((left, right) => {
            if (state.hfSort === 'downloads') return (right.downloads || 0) - (left.downloads || 0);
            if (state.hfSort === 'likes') return (right.likes || 0) - (left.likes || 0);
            if (state.hfSort === 'newest') {
                return Date.parse(right.createdAt || right.lastModified || '') - Date.parse(left.createdAt || left.lastModified || '');
            }
            const score = (model: RdHfModel) => (model.downloads || 0) + (model.likes || 0) * 100;
            return score(right) - score(left);
        });
    results.replaceChildren();
    if (!models.length) { results.appendChild(h('div', 'kv', '필터 조건에 맞는 결과 없음')); return; }
    for (const m of models) {
        const item = h('div', 'hf-item');
        const top = h('div', 'row');
        top.style.justifyContent = 'space-between';
        top.appendChild(h('div', 'repo', m.id));
        const treeBtn = h('button', 'icon-btn hf-tree-toggle', '▤');
        treeBtn.type = 'button';
        treeBtn.title = '파일/크기 보기';
        treeBtn.setAttribute('aria-label', '파일/크기 보기');
        treeBtn.addEventListener('click', () => void hfTree(m.id, item));
        top.appendChild(treeBtn);
        item.appendChild(top);
        const meta = h('div', 'hf-model-meta');
        const published = m.lastModified || m.createdAt;
        meta.appendChild(h('span', undefined, `↓ ${(m.downloads ?? 0).toLocaleString()}`));
        meta.appendChild(h('span', undefined, `♥ ${(m.likes ?? 0).toLocaleString()}`));
        meta.appendChild(h('span', undefined, published ? `배포/업데이트 ${new Date(published).toLocaleDateString('ko-KR')}` : '배포일 정보 없음'));
        item.appendChild(meta);
        results.appendChild(item);
    }
}

async function hfTree(repo: string, container: HTMLElement) {
    let tree = container.querySelector('.hf-tree') as HTMLElement | null;
    if (tree) { tree.remove(); return; }
    tree = h('div', 'hf-tree');
    container.appendChild(tree);
    tree.appendChild(h('div', 'kv', '불러오는 중...'));
    const res = await api.hfTree(repo);
    tree.replaceChildren();
    if (!res.ok) { tree.appendChild(h('div', 'kv', '목록 실패: ' + (res.error ?? ''))); return; }
    const files = res.entries.filter((e) => e.type === 'file' && e.isGguf);
    if (!files.length) { tree.appendChild(h('div', 'kv', 'GGUF 파일 없음')); return; }
    // sizes are shown BEFORE any download
    for (const f of files) {
        const row = h('div', 'hf-file');
        row.appendChild(h('span', 'mono', f.path));
        const right = h('div', 'row');
        right.style.gap = '8px';
        right.appendChild(h('span', 'size', fmtBytes(f.size))); // size before download
        const progress = h('span', 'hf-download-progress', '');
        progress.dataset.hfDownload = `${repo}\u0000${f.path}`;
        const dl = h('button', 'icon-btn hf-download-btn', '↓');
        dl.type = 'button';
        dl.title = '다운로드';
        dl.setAttribute('aria-label', '다운로드');
        dl.dataset.hfAction = `${repo}\u0000${f.path}`;
        let downloading = false;
        dl.addEventListener('click', async () => {
            if (downloading) {
                dl.disabled = true;
                progress.textContent = '중지 중...';
                await api.hfDownloadCancel(repo, f.path);
                return;
            }
            downloading = true;
            dl.disabled = true;
            dl.classList.add('downloading');
            dl.textContent = '■';
            dl.title = '다운로드 중지';
            dl.disabled = false;
            progress.textContent = '진행 중 0%';
            const r = await api.hfDownload(repo, f.path, f.size);
            downloading = false;
            dl.classList.remove('downloading');
            if (r.ok && r.path) {
                state.gguf = r.path;
                dl.textContent = '✓';
                dl.title = '다운로드 완료';
                progress.textContent = '100%';
                dl.disabled = true;
            } else if (r.error === 'cancelled') {
                dl.disabled = false;
                dl.textContent = '↓';
                dl.title = '다운로드';
                progress.textContent = '중지됨';
            } else {
                dl.disabled = false;
                dl.textContent = '↻';
                dl.title = '다운로드 실패 · 다시 시도';
                progress.textContent = '실패';
            }
        });
        right.appendChild(progress);
        right.appendChild(dl);
        row.appendChild(right);
        tree.appendChild(row);
    }
}

function handleHfDownloadProgress(progress: RdHfDownloadProgress) {
    const key = `${progress.repo}\u0000${progress.file}`;
    for (const element of Array.from(document.querySelectorAll<HTMLElement>('[data-hf-download]'))) {
        if (element.dataset.hfDownload !== key) continue;
        element.textContent = progress.status === 'cancelled'
            ? '중지됨'
            : progress.percent === undefined
            ? `${fmtBytes(progress.bytes)}`
            : `${progress.status === 'downloading' ? '진행 중 ' : ''}${progress.percent}%`;
        element.title = progress.total
            ? `${fmtBytes(progress.bytes)} / ${fmtBytes(progress.total)}`
            : `${fmtBytes(progress.bytes)} 수신`;
    }
}

// ---- reports page ----

function renderReports(content: HTMLElement) {
    const card = h('div', 'card');
    card.appendChild(h('h3', undefined, '보고서'));
    card.appendChild(h('div', 'kv',
        state.lastReportDir
            ? `마지막 보고서: ${state.lastReportDir}`
            : '아직 생성된 보고서가 없습니다. 스캔을 실행하면 report.json / report.md / findings.sarif 가 저장됩니다.'));
    card.appendChild(h('div', 'kv', `Findings: ${state.lastFindings.length}`));
    const openBtn = h('button', 'btn btn-primary', '폴더 열기');
    openBtn.type = 'button';
    openBtn.style.marginTop = '10px';
    openBtn.addEventListener('click', () => void api.openReportsDir(state.lastReportDir || undefined));
    card.appendChild(openBtn);
    content.appendChild(card);

    const history = h('div', 'card');
    const historyHead = h('div', 'row');
    historyHead.appendChild(h('h3', undefined, state.language === 'ko' ? '실행 이력' : 'Run history'));
    const refresh = h('button', 'btn', state.language === 'ko' ? '새로고침' : 'Refresh');
    refresh.type = 'button';
    refresh.style.marginLeft = 'auto';
    refresh.addEventListener('click', () => { void refreshRunHistory(true); });
    historyHead.appendChild(refresh);
    history.appendChild(historyHead);
    if (!state.runSessions.length) {
        history.appendChild(h('div', 'kv', state.language === 'ko'
            ? '저장된 실행 기록이 없습니다.'
            : 'No saved runs yet.'));
    } else {
        const table = h('table', 'tbl run-history');
        const thead = h('thead');
        const header = h('tr');
        for (const label of [state.language === 'ko' ? '상태' : 'Status', 'Run', 'Target', 'Candidate', 'Verified', '']) {
            header.appendChild(h('th', undefined, label));
        }
        thead.appendChild(header);
        table.appendChild(thead);
        const tbody = h('tbody');
        for (const run of state.runSessions) {
            const row = h('tr');
            row.appendChild(h('td', `run-status run-${run.status}`, run.status));
            const selected = run.runId === state.lastRunId;
            const runButton = h('button', 'btn-link', run.runId);
            runButton.type = 'button';
            runButton.title = run.checkpointPath || run.phase;
            if (selected) runButton.classList.add('selected');
            runButton.addEventListener('click', () => {
                state.lastRunId = run.runId;
                state.lastReportDir = run.reportDir;
                renderContent();
            });
            const runCell = h('td');
            runCell.appendChild(runButton);
            row.appendChild(runCell);
            row.appendChild(h('td', 'mono', run.target));
            row.appendChild(h('td', undefined, String(Math.max(0, (run.findingCount || 0) - (run.verifiedFindingCount || 0)))));
            row.appendChild(h('td', undefined, String(run.verifiedFindingCount || 0)));
            const action = h('td');
            if (run.resumable) {
                const resume = h('button', 'btn', state.language === 'ko' ? '이어하기' : 'Resume');
                resume.type = 'button';
                resume.disabled = state.running;
                resume.title = run.checkpointPath || 'Resume selected checkpoint';
                resume.addEventListener('click', async () => {
                    state.running = true;
                    updateRunButtons();
                    const result = await api.resumeRun(run.runId);
                    if (!result.started) {
                        state.running = false;
                        updateRunButtons();
                        log('재개 실패: ' + (result.error || ''));
                    }
                });
                action.appendChild(resume);
            }
            row.appendChild(action);
            tbody.appendChild(row);
        }
        table.appendChild(tbody);
        history.appendChild(table);
    }
    history.appendChild(h('div', 'kv mono', state.runSessions.find((run) => run.runId === state.lastRunId)?.checkpointPath || ''));
    content.appendChild(history);

    if (state.lastOutput) {
        const out = h('div', 'card');
        out.appendChild(h('h3', undefined, '모델 답변'));
        const pre = h('textarea', 'mono');
        pre.readOnly = true;
        pre.value = state.lastOutput;
        pre.style.height = '120px'; pre.style.width = '100%';
        out.appendChild(pre);
        content.appendChild(out);
    }

    if (state.lastFindings.length) {
        const f = h('div', 'card');
        f.appendChild(h('h3', undefined, 'Findings'));
        const table = h('table', 'tbl');
        const thead = h('thead');
        const tr = h('tr');
        for (const t of ['stage', 'severity', 'confidence', 'title', 'category', 'id']) tr.appendChild(h('th', undefined, t));
        thead.appendChild(tr);
        table.appendChild(thead);
        const tbody = h('tbody');
        for (const fd of state.lastFindings) {
            const r = h('tr');
            r.appendChild(h('td', `finding-stage stage-${fd.stage}`, fd.stage));
            r.appendChild(h('td', sevClass(fd.severity), fd.severity));
            r.appendChild(h('td', undefined, fd.confidence));
            r.appendChild(h('td', undefined, fd.title));
            r.appendChild(h('td', undefined, fd.category));
            r.appendChild(h('td', 'mono', fd.id));
            tbody.appendChild(r);
        }
        table.appendChild(tbody);
        f.appendChild(table);
        content.appendChild(f);
    }
}

async function refreshRunHistory(rerender = false) {
    try {
        const result = await api.listRunSessions();
        state.runSessions = result.sessions || [];
        if (rerender && state.nav === 2) renderContent();
    } catch (error) {
        window.__rd_errors.push('run history: ' + String(error));
    }
}

// ---- Red marketplace ----

async function refreshRedState() {
    const [auth, installed, catalog] = await Promise.all([
        api.redAuthStatus(),
        api.redInstalled(),
        api.redCatalog(),
    ]);
    state.redAuth = auth;
    state.redInstalled = installed.packages || [];
    state.redItems = catalog.items || [];
    hydrateInstalledAgents();
    if (!catalog.ok) state.redStatus = catalog.error || '마켓 조회 실패';
    if (auth.pending) void pollRedAuth();
}

function hydrateInstalledAgents() {
    for (const installed of state.redInstalled) {
        const agent = installed.package.agent;
        if (!agent) continue;
        const existing = state.agents.find((entry) => entry.name === agent.name);
        if (!existing) {
            state.agents.push({
                id: state.nextAgentId++,
                name: agent.name,
                role: agent.role,
                systemPrompt: agent.prompt,
                safetyPolicy: installed.package.aiDescription?.safetyBoundary || DEFAULT_AGENT_SAFETY_POLICY,
                model: installed.modelPath || (installed.package.model ? `${installed.package.model.repository}:${installed.package.model.file}` : 'local GGUF'),
                enabled: false,
            });
        } else if (installed.modelPath) {
            existing.model = installed.modelPath;
        }
        if (existing) {
            existing.systemPrompt ||= agent.prompt;
            existing.safetyPolicy ||= installed.package.aiDescription?.safetyBoundary || DEFAULT_AGENT_SAFETY_POLICY;
        }
    }
    renderAgents();
}

let redPollTimer: number | null = null;
async function pollRedAuth() {
    if (redPollTimer !== null) return;
    redPollTimer = window.setInterval(async () => {
        const result = await api.redAuthPoll();
        if (result.ok || (result.status !== 'authorization_pending' && result.status !== 'slow_down')) {
            if (redPollTimer !== null) window.clearInterval(redPollTimer);
            redPollTimer = null;
            state.redStatus = result.ok ? 'Dokebi 계정이 연결되었습니다.' : result.error || '연결 실패';
            await refreshRedState();
            renderContent();
        }
    }, 5000);
}

async function selectRedItem(id: string) {
    state.redStatus = '상세 정보를 불러오는 중...';
    renderContent();
    const result = await api.redCatalogDetail(id);
    if (result.ok && result.detail) {
        state.redDetail = result.detail;
        if (state.redAuth.connected) {
            const managers = await api.redManagers(id);
            state.redManagers = managers.managers || [];
            if (!managers.ok) state.redStatus = managers.error || '';
        } else state.redManagers = [];
    } else state.redStatus = result.error || '상세 조회 실패';
    renderContent();
}

async function installRedItem(item: RdRedItem) {
    if (!state.redAuth.connected) {
        const started = await api.redAuthStart();
        state.redStatus = started.ok ? `브라우저에서 코드 ${started.userCode || ''}를 승인해 주세요.` : started.error || '로그인 시작 실패';
        await refreshRedState();
        renderContent();
        return;
    }
    state.redStatus = `${item.title} 설치 중...`;
    renderContent();
    const result = await api.redInstall(item.id, item.currentVersion);
    if (!result.ok || !result.installed) {
        state.redStatus = result.error || (result.findings || []).join(', ') || '설치 실패';
        renderContent();
        return;
    }
    const pkg = result.installed.package;
    const agent = pkg.agent;
    if (agent) {
        state.maxLoops = agent.maxLoops || 1;
        state.goal = agent.goal || state.goal;
        state.language = agent.language || state.language;
        document.documentElement.lang = state.language;
        localStorage.setItem('rd-language', state.language);
        applyStaticLanguage();
        updateExecutionProfilePill();
        const existing = state.agents.findIndex((entry) => entry.name === agent.name);
        if (existing >= 0) {
            state.agents[existing] = {
                ...state.agents[existing],
                role: agent.role,
                systemPrompt: agent.prompt,
                safetyPolicy: pkg.aiDescription?.safetyBoundary || state.agents[existing].safetyPolicy || DEFAULT_AGENT_SAFETY_POLICY,
                model: result.installed.modelPath || (pkg.model ? `${pkg.model.repository}:${pkg.model.file}` : 'local GGUF'),
                enabled: false,
            };
            state.selectedAgent = existing;
        } else {
            state.agents.push({
                id: state.nextAgentId++,
                name: agent.name,
                role: agent.role,
                systemPrompt: agent.prompt,
                safetyPolicy: pkg.aiDescription?.safetyBoundary || DEFAULT_AGENT_SAFETY_POLICY,
                model: result.installed.modelPath || (pkg.model ? `${pkg.model.repository}:${pkg.model.file}` : 'local GGUF'),
                enabled: false,
            });
            state.selectedAgent = state.agents.length - 1;
        }
        renderAgents();
    }
    if (result.installed.modelPath) state.gguf = result.installed.modelPath;
    const scenarioRes = await api.scenarios();
    state.scenarios = scenarioRes.scenarios || [];
    state.redStatus = `${item.title} 설치 완료. 모델이 없으면 모델 다운로드 버튼으로 연결하세요.`;
    await refreshRedState();
    renderContent();
}

function packageDraftFromCurrentState(): RdRedPackage {
    const scenario = currentScenario();
    const agent = state.selectedAgent >= 0 ? state.agents[state.selectedAgent] : null;
    return {
        schemaVersion: 1,
        title: scenario?.title || '새 Red Dokebi 시나리오',
        summary: scenario?.summary || '',
        kind: 'scenario',
        semver: '1.0.0',
        category: scenario?.category || 'Web',
        riskClass: 'low',
        executionProfile: 'observation',
        capabilities: [],
        tags: scenario?.tags || ['authorized-testing'],
        scenarioXml: scenario
            ? `<scenarios><scenario id="${scenario.id}"><title>${escapeXml(scenario.title)}</title><summary>${escapeXml(scenario.summary)}</summary><brief>${escapeXml(scenario.brief)}</brief><non_destructive>true</non_destructive></scenario></scenarios>`
            : '',
        aiDescription: {
            purpose: scenario?.description || '명확한 비파괴 검사 목적을 작성하세요.',
            preconditions: ['대상에 대한 명시적 승인', '허용된 scope'],
            expectedObservations: scenario?.look_for || ['검증 가능한 관찰'],
            safetyBoundary: '승인된 대상에 GET-only 비파괴 검사만 수행하고 상태를 변경하지 않는다.',
            falsePositives: scenario?.false_positives || [],
        },
        poc: {
            file: 'poc.md',
            language: 'markdown',
            executionMode: 'manual-reviewed',
            source: '# PoC\\n검토 가능한 재현 절차와 안전 경계를 작성하세요.',
        },
        model: null,
        agent: agent ? {
            name: agent.name,
            role: agent.role,
            prompt: agent.systemPrompt || DEFAULT_AGENT_SYSTEM_PROMPT,
            scenarioIds: scenario ? [scenario.id] : [],
            maxTokens: 256,
            maxLoops: state.maxLoops,
            goal: state.goal,
            language: state.language,
            targetCategory: state.targetCategory,
        } : null,
        localValidation: {
            validated: false,
            appVersion: '0.1.0',
            outcome: 'draft',
            findingCount: 0,
            durationMs: 0,
        },
    };
}

function escapeXml(value: string) {
    return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}

function renderMarketplace(content: HTMLElement) {
    const account = h('div', 'card');
    account.appendChild(h('h3', undefined, 'Dokebi Red Marketplace'));
    const accountRow = h('div', 'row');
    if (state.redAuth.connected) {
        accountRow.appendChild(h('span', 'badge', `연결됨 · ${state.redAuth.username || 'Dokebi user'}`));
        const logout = h('button', 'btn', '연결 해제');
        logout.type = 'button';
        logout.addEventListener('click', async () => { await api.redAuthLogout(); await refreshRedState(); renderContent(); });
        accountRow.appendChild(logout);
    } else {
        const login = h('button', 'btn btn-primary', state.redAuth.pending ? `코드 ${state.redAuth.userCode || ''} 승인` : '브라우저 로그인');
        login.type = 'button';
        login.addEventListener('click', async () => {
            const result = await api.redAuthStart();
            state.redStatus = result.ok ? `브라우저에서 코드 ${result.userCode || ''}를 승인해 주세요.` : result.error || '로그인 실패';
            await refreshRedState();
            renderContent();
        });
        accountRow.appendChild(login);
    }
    const telemetry = h('label', 'check');
    const telemetryInput = h('input');
    telemetryInput.type = 'checkbox';
    telemetryInput.checked = state.redTelemetry;
    telemetryInput.addEventListener('change', async () => {
        state.redTelemetry = telemetryInput.checked;
        await api.redTelemetry(state.redTelemetry);
        state.redStatus = state.redTelemetry ? '대상/evidence 없이 익명 실행 결과를 전송합니다.' : '실행 결과 전송을 끄었습니다.';
        renderContent();
    });
    telemetry.appendChild(telemetryInput);
    telemetry.appendChild(h('span', undefined, '익명 실행 통계 공유'));
    accountRow.appendChild(telemetry);
    account.appendChild(accountRow);
    if (state.redStatus) account.appendChild(h('div', 'kv', state.redStatus));
    content.appendChild(account);

    const grid = h('div', 'market-grid');
    const listCard = h('div', 'card');
    listCard.appendChild(h('h3', undefined, '시나리오 · Agent · PoC'));
    for (const item of state.redItems) {
        const row = h('div', 'market-item');
        if (state.redDetail?.item.id === item.id) row.classList.add('selected');
        const title = h('button', 'market-title', item.title);
        title.type = 'button';
        title.addEventListener('click', () => void selectRedItem(item.id));
        row.appendChild(title);
        row.appendChild(h('div', 'kv', item.summary));
        row.appendChild(h('div', 'kv', `${item.publisherName} · v${item.currentVersion} · ↓${item.downloadCount} · ♥${item.likeCount} · ★${item.averageRating ?? '-'} (${item.ratingCount}) · ${item.commentCount} 댓글`));
        const installed = state.redInstalled.find((entry) => entry.itemId === item.id);
        const needsUpdate = installed && installed.version < item.currentVersion;
        const install = h('button', 'btn', needsUpdate ? `v${item.currentVersion} 업데이트` : installed ? `v${installed.version} 설치됨` : '가져오기');
        install.type = 'button';
        install.disabled = Boolean(installed && !needsUpdate);
        install.addEventListener('click', () => void installRedItem(item));
        row.appendChild(install);
        listCard.appendChild(row);
    }
    if (!state.redItems.length) listCard.appendChild(h('div', 'kv', '게시된 항목이 없습니다.'));
    grid.appendChild(listCard);

    const detailCard = h('div', 'card');
    detailCard.appendChild(h('h3', undefined, '선택 항목'));
    const detail = state.redDetail;
    if (detail) {
        detailCard.appendChild(h('div', 'kv', detail.item.manifest.aiDescription?.purpose || detail.item.summary));
        detailCard.appendChild(h('div', 'kv', `안전 경계: ${detail.item.manifest.aiDescription?.safetyBoundary || '-'}`));
        if (detail.item.manifest.agent) {
            detailCard.appendChild(h('div', 'kv', `Agent: ${detail.item.manifest.agent.name} · ${detail.item.manifest.agent.role}`));
            const prompt = h('pre', 'mono market-code', detail.item.manifest.agent.prompt);
            detailCard.appendChild(prompt);
        }
        if (detail.item.manifest.poc) {
            detailCard.appendChild(h('div', 'kv', `PoC: ${detail.item.manifest.poc.file} · 자동 실행 안 함`));
            detailCard.appendChild(h('pre', 'mono market-code', detail.item.manifest.poc.source));
        }
        const installed = state.redInstalled.find((entry) => entry.itemId === detail.item.id);
        if (detail.item.manifest.model) {
            const model = detail.item.manifest.model;
            detailCard.appendChild(h('div', 'kv', `Model: ${model.repository}@${model.revision}:${model.file}`));
            detailCard.appendChild(h('div', 'kv', `${fmtBytes(model.sizeBytes)} · ${model.license || 'license 확인 필요'}`));
            if (installed) {
                const modelButton = h('button', 'btn btn-primary', installed.modelPath ? '모델 사용 가능' : '모델 다운로드');
                modelButton.type = 'button';
                modelButton.disabled = Boolean(installed.modelPath);
                modelButton.addEventListener('click', async () => {
                    modelButton.disabled = true;
                    modelButton.textContent = '다운로드 중...';
                    const result = await api.redDownloadModel(detail.item.id);
                    if (result.ok && result.path) {
                        state.gguf = result.path;
                        state.redStatus = '모델 다운로드와 시나리오 연결이 완료되었습니다.';
                    } else state.redStatus = result.error || '모델 다운로드 실패';
                    await refreshRedState();
                    renderContent();
                });
                detailCard.appendChild(modelButton);
            }
        }
        if (state.redAuth.connected) {
            detailCard.appendChild(h('h3', undefined, '관리 인원'));
            for (const manager of state.redManagers) {
                const managerRow = h('div', 'row');
                managerRow.appendChild(h('span', 'kv', `${manager.username} · ${manager.role}`));
                if (manager.removable) {
                    const remove = h('button', 'btn', '제거');
                    remove.type = 'button';
                    remove.addEventListener('click', async () => {
                        const result = await api.redRemoveManager(detail.item.id, manager.userId);
                        state.redStatus = result.ok ? `${manager.username} 관리 권한을 제거했습니다.` : result.error || '제거 실패';
                        await selectRedItem(detail.item.id);
                    });
                    managerRow.appendChild(remove);
                }
                detailCard.appendChild(managerRow);
            }
            if (detail.item.owner) {
                const inviteRow = h('div', 'row');
                const username = h('input');
                username.type = 'text';
                username.placeholder = 'Dokebi 사용자 이름';
                const add = h('button', 'btn', '추가');
                add.type = 'button';
                add.addEventListener('click', async () => {
                    const result = await api.redAddManager(detail.item.id, username.value);
                    state.redStatus = result.ok ? `${result.manager?.username || username.value} 관리 인원을 추가했습니다.` : result.error || '추가 실패';
                    await selectRedItem(detail.item.id);
                });
                inviteRow.appendChild(username);
                inviteRow.appendChild(add);
                detailCard.appendChild(inviteRow);
            }
        }
    } else detailCard.appendChild(h('div', 'kv', '목록에서 항목을 선택하세요.'));
    grid.appendChild(detailCard);
    content.appendChild(grid);

    const publish = h('div', 'card');
    publish.appendChild(h('h3', undefined, '현재 작업 게시'));
    publish.appendChild(h('div', 'kv', '대상 URL과 실행 evidence는 제외됩니다. 자동 검사 통과 시 즉시 공개됩니다. PoC는 자동 실행되지 않습니다.'));
    const editor = h('textarea', 'mono market-editor');
    editor.value = JSON.stringify(packageDraftFromCurrentState(), null, 2);
    publish.appendChild(editor);
    const publishButton = h('button', 'btn btn-primary', 'Dokebi Red에 게시');
    publishButton.type = 'button';
    publishButton.addEventListener('click', async () => {
        if (!state.redAuth.connected) {
            const start = await api.redAuthStart();
            state.redStatus = start.ok ? `브라우저에서 코드 ${start.userCode || ''}를 승인해 주세요.` : start.error || '로그인 실패';
            await refreshRedState();
            renderContent();
            return;
        }
        try {
            const result = await api.redPublish(JSON.parse(editor.value) as RdRedPackage);
            state.redStatus = result.ok ? `게시 완료: ${result.id} v${result.version}` : `${result.error || '게시 실패'} ${result.findings?.join(' · ') || ''}`;
        } catch (error) {
            state.redStatus = 'JSON 형식 오류: ' + String(error);
        }
        await refreshRedState();
        renderContent();
    });
    publish.appendChild(publishButton);
    content.appendChild(publish);
}

// ---- settings page ----

function renderSettings(content: HTMLElement) {
    const card = h('div', 'card');
    card.appendChild(h('h3', undefined, t('settings')));

    const languageRow = h('div', 'field');
    languageRow.appendChild(h('label', undefined, t('language')));
    const languageSelect = h('select');
    for (const [value, label] of [['ko', '한국어'], ['en', 'English']] as const) {
        const option = h('option', undefined, label);
        option.value = value;
        option.selected = state.language === value;
        languageSelect.appendChild(option);
    }
    languageSelect.addEventListener('change', () => {
        state.language = languageSelect.value as 'ko' | 'en';
        localStorage.setItem('rd-language', state.language);
        document.documentElement.lang = state.language;
        applyStaticLanguage();
        renderContent();
        updateRunButtons();
    });
    languageRow.appendChild(languageSelect);
    card.appendChild(languageRow);

    const themeRow = h('div', 'field');
    themeRow.appendChild(h('label', undefined, '테마'));
    const tr = h('div', 'row');
    const darkBtn = h('button', 'btn', '다크');
    darkBtn.type = 'button';
    darkBtn.addEventListener('click', () => setTheme('dark'));
    const lightBtn = h('button', 'btn', '라이트');
    lightBtn.type = 'button';
    lightBtn.addEventListener('click', () => setTheme('light'));
    tr.appendChild(darkBtn); tr.appendChild(lightBtn);
    themeRow.appendChild(tr);
    card.appendChild(themeRow);

    const policy = h('div', 'kv', '');
    policy.appendChild(h('div', undefined, t('safety')));
    const ul = h('ul');
    for (const s of [
        '승인된 범위에서만 동작',
        'GET only, 페이로드 없음, 상태 변경 없음',
        '무차별 대입/유출 없음',
        'GGUF-only 로컬 추론 · API 없음',
        '다운로드한 모델 가중치는 실행하지 않음',
        '안전·스코프·추론은 Rust 코어에서 재검증',
    ]) ul.appendChild(h('li', undefined, s));
    policy.appendChild(ul);
    card.appendChild(policy);
    content.appendChild(card);

    const modelCard = h('div', 'card');
    modelCard.appendChild(h('h3', undefined, '모델 프로필 · GGUF / API 토큰'));
    modelCard.appendChild(h('div', 'kv', 'API 토큰은 renderer나 로그에 저장되지 않고 Electron main process의 암호화 저장소에만 보관됩니다.'));
    const kind = h('select');
    const ggufOption = h('option', undefined, 'Hugging Face GGUF (로컬)'); ggufOption.value = 'hf-gguf';
    const apiOption = h('option', undefined, 'OpenAI-compatible API'); apiOption.value = 'openai-compatible';
    kind.appendChild(ggufOption); kind.appendChild(apiOption);
    modelCard.appendChild(h('label', undefined, t('provider')));
    modelCard.appendChild(kind);

    const labelInput = h('input'); labelInput.type = 'text'; labelInput.placeholder = '프로필 이름';
    const pathInput = h('input'); pathInput.type = 'text'; pathInput.placeholder = 'GGUF 절대 경로';
    pathInput.value = state.gguf;
    const endpointInput = h('input'); endpointInput.type = 'text'; endpointInput.placeholder = 'https://api.openai.com/v1 또는 사내 OpenAI-compatible endpoint';
    const modelInput = h('input'); modelInput.type = 'text'; modelInput.placeholder = 'API model name';
    const tokenInput = h('input'); tokenInput.type = 'password'; tokenInput.placeholder = 'API token (암호화 저장)';
    for (const input of [labelInput, pathInput, endpointInput, modelInput, tokenInput]) {
        input.style.marginTop = '8px';
        modelCard.appendChild(input);
    }
    const save = h('button', 'btn btn-primary', '모델 프로필 저장');
    save.type = 'button';
    save.style.marginTop = '10px';
    save.addEventListener('click', async () => {
        const result = await api.saveModelProfile({
            id: crypto.randomUUID(),
            label: labelInput.value || modelInput.value || '모델',
            kind: kind.value as 'hf-gguf' | 'openai-compatible',
            ggufPath: pathInput.value || undefined,
            baseUrl: endpointInput.value || undefined,
            model: modelInput.value || undefined,
            maxContextTokens: 32768,
            apiToken: tokenInput.value || undefined,
        });
        if (result.ok && result.profile) {
            state.modelProfiles.push(result.profile);
            state.redStatus = '모델 프로필을 암호화 저장했습니다.';
            tokenInput.value = '';
            renderContent();
        } else state.redStatus = result.error || '모델 프로필 저장 실패';
    });
    modelCard.appendChild(save);
    const profiles = h('div', 'hf-results');
    for (const profile of state.modelProfiles) {
        const item = h('div', 'hf-item');
        item.appendChild(h('div', 'repo', `${profile.label} · ${profile.kind === 'hf-gguf' ? profile.ggufPath || 'GGUF' : `${profile.baseUrl} / ${profile.model}`}`));
        const remove = h('button', 'btn', '삭제');
        remove.type = 'button';
        remove.addEventListener('click', async () => {
            await api.deleteModelProfile(profile.id);
            state.modelProfiles = state.modelProfiles.filter((entry) => entry.id !== profile.id);
            renderContent();
        });
        item.appendChild(remove);
        profiles.appendChild(item);
    }
    modelCard.appendChild(profiles);
    content.appendChild(modelCard);

    const agentCard = h('div', 'card');
    agentCard.appendChild(h('h3', undefined, '에이전트별 Think / Act / Verify 모델'));
    const selected = state.agents[state.selectedAgent];
    if (!selected) {
        agentCard.appendChild(h('div', 'kv', '오른쪽에서 에이전트를 선택하세요.'));
    } else {
        const models = ensureAgentModels(selected);
        const nameField = h('div', 'field');
        nameField.appendChild(h('label', undefined, state.language === 'ko' ? '에이전트 이름' : 'Agent name'));
        const nameInput = h('input');
        nameInput.type = 'text';
        nameInput.value = selected.name;
        nameInput.addEventListener('input', () => {
            selected.name = nameInput.value;
            renderAgents();
        });
        nameField.appendChild(nameInput);
        agentCard.appendChild(nameField);
        const roleField = h('div', 'field');
        roleField.appendChild(h('label', undefined, state.language === 'ko' ? '역할 / 시스템 역할' : 'Role / system role'));
        const roleInput = h('input');
        roleInput.type = 'text';
        roleInput.value = selected.role;
        roleInput.addEventListener('input', () => { selected.role = roleInput.value; renderAgents(); });
        roleField.appendChild(roleInput);
        agentCard.appendChild(roleField);
        const promptSection = h('section', 'agent-policy-editor');
        promptSection.appendChild(h('h4', undefined, state.language === 'ko' ? '에이전트 지시' : 'Agent instructions'));
        promptSection.appendChild(h('div', 'workflow-help', state.language === 'ko'
            ? '시스템 프롬프트는 행동과 출력 형식을 정하고, 안전 정책은 허용 범위와 금지 행동을 별도로 제한합니다. Rust core의 하드 정책은 이 설정으로 완화할 수 없습니다.'
            : 'The system prompt defines behavior and output. The safety policy separately limits scope and prohibited actions. Rust core hard controls cannot be relaxed here.'));
        const systemField = h('div', 'field');
        systemField.appendChild(h('label', undefined, state.language === 'ko' ? '시스템 프롬프트' : 'System prompt'));
        const systemPrompt = h('textarea', 'agent-prompt-editor');
        systemPrompt.rows = 7;
        systemPrompt.value = selected.systemPrompt || DEFAULT_AGENT_SYSTEM_PROMPT;
        systemPrompt.placeholder = state.language === 'ko' ? 'Agent의 역할, 판단 기준, 출력 형식을 작성하세요.' : 'Describe this agent’s role, decision criteria, and output format.';
        systemPrompt.addEventListener('input', () => { selected.systemPrompt = systemPrompt.value; });
        systemField.appendChild(systemPrompt);
        promptSection.appendChild(systemField);
        const safetyField = h('div', 'field');
        safetyField.appendChild(h('label', undefined, state.language === 'ko' ? '안전 정책' : 'Safety policy'));
        const safetyPolicy = h('textarea', 'agent-safety-editor');
        safetyPolicy.rows = 6;
        safetyPolicy.value = selected.safetyPolicy || DEFAULT_AGENT_SAFETY_POLICY;
        safetyPolicy.placeholder = state.language === 'ko' ? '승인 범위, 금지 행동, 증거/비밀정보 처리 기준을 작성하세요.' : 'Describe approved scope, prohibited behavior, and evidence/secret handling.';
        safetyPolicy.addEventListener('input', () => { selected.safetyPolicy = safetyPolicy.value; });
        safetyField.appendChild(safetyPolicy);
        promptSection.appendChild(safetyField);
        agentCard.appendChild(promptSection);
        const enabled = h('label', 'check');
        const enabledCheck = h('input');
        enabledCheck.type = 'checkbox';
        enabledCheck.checked = selected.enabled;
        enabledCheck.addEventListener('change', () => { selected.enabled = enabledCheck.checked; void api.saveAgentProfiles(runtimeAgents()); });
        enabled.appendChild(enabledCheck);
        enabled.appendChild(h('span', undefined, state.language === 'ko' ? '실행에 포함' : 'Include in runs'));
        agentCard.appendChild(enabled);
        for (const role of ['think', 'act', 'verify'] as const) {
            const field = h('div', 'field');
            field.appendChild(h('label', undefined, `${role.toUpperCase()} 모델`));
            const select = h('select');
            if (!state.modelProfiles.length) {
                const option = h('option', undefined, '설정에서 모델 프로필을 먼저 추가하세요');
                option.value = '';
                select.appendChild(option);
            }
            for (const profile of state.modelProfiles) {
                const option = h('option', undefined, profile.label);
                option.value = profile.id;
                option.selected = models[role]?.id === profile.id;
                select.appendChild(option);
            }
            select.addEventListener('change', () => {
                const chosen = state.modelProfiles.find((entry) => entry.id === select.value);
                if (chosen) models[role] = chosen;
                void api.saveAgentProfiles(runtimeAgents());
            });
            field.appendChild(select);
            agentCard.appendChild(field);
        }
        const loopField = h('div', 'field');
        loopField.appendChild(h('label', undefined, t('loops')));
        const agentLoops = h('input');
        agentLoops.type = 'number';
        agentLoops.min = '1';
        agentLoops.max = '8';
        agentLoops.value = String(selected.maxLoops || state.maxLoops);
        agentLoops.addEventListener('input', () => {
            selected.maxLoops = Math.max(1, Math.min(8, Number(agentLoops.value || 1)));
            state.maxLoops = selected.maxLoops;
        });
        loopField.appendChild(agentLoops);
        agentCard.appendChild(loopField);

        const note = h('div', 'kv', state.language === 'ko'
            ? 'Think는 계획/추론, Act는 실행/도구 선택, Verify는 목표 달성 여부와 증거를 독립 검증합니다.'
            : 'Think plans, Act chooses/executes tools, and Verify independently checks evidence and goal status.');
        agentCard.appendChild(note);
        const saveAgent = h('button', 'btn btn-primary', state.language === 'ko' ? '에이전트 설정 저장' : 'Save agent settings');
        saveAgent.type = 'button';
        saveAgent.addEventListener('click', async () => {
            const result = await api.saveAgentProfiles(runtimeAgents());
            state.redStatus = result.ok ? (state.language === 'ko' ? '에이전트 설정 저장 완료' : 'Agent settings saved') : (state.language === 'ko' ? '저장 실패' : 'Save failed');
            renderAgents();
        });
        agentCard.appendChild(saveAgent);
    }
    content.appendChild(agentCard);

    const execution = h('div', 'card');
    execution.appendChild(h('h3', undefined, '실행 위험도'));
    const goalField = h('textarea', 'market-editor');
    goalField.style.height = '90px';
    goalField.value = state.goal;
    goalField.placeholder = state.language === 'ko'
        ? '예: 승인된 Lab에서 POST 변경이 실제로 적용되고 cleanup 후 원복되는지 검증'
        : 'Example: Verify the approved Lab POST mutates state and cleanup restores it';
    goalField.addEventListener('input', () => { state.goal = goalField.value; });
    execution.appendChild(h('label', undefined, t('goal')));
    execution.appendChild(goalField);
    const loops = h('input');
    loops.type = 'number';
    loops.min = '1';
    loops.max = '8';
    loops.value = String(state.maxLoops);
    loops.addEventListener('input', () => {
        state.maxLoops = Math.max(1, Math.min(8, Number(loops.value || 1)));
    });
    execution.appendChild(h('label', undefined, t('loops')));
    execution.appendChild(loops);
    const impactChoices = h('div', 'impact-options');
    for (const [value, title, detail] of [
        ['observation', state.language === 'ko' ? '비파괴' : 'Non-destructive', state.language === 'ko' ? 'GET / HEAD / OPTIONS, 상태 변경 없음' : 'GET / HEAD / OPTIONS, no state change'],
        ['controlled-validation', state.language === 'ko' ? '제어 검증' : 'Controlled validation', state.language === 'ko' ? 'POST / PUT / PATCH, cleanup 필수' : 'POST / PUT / PATCH, cleanup required'],
        ['intrusive-lab', state.language === 'ko' ? '파괴 / 침투 Lab' : 'Destructive / Intrusive Lab', state.language === 'ko' ? 'DELETE · exploit · 격리 sandbox 필수' : 'DELETE · exploit · isolated sandbox required'],
    ] as const) {
        const choice = h('label', 'impact-option' + (state.executionProfile === value ? ' selected' : ''));
        const radio = h('input');
        radio.type = 'radio';
        radio.name = 'execution-impact';
        radio.value = value;
        radio.checked = state.executionProfile === value;
        radio.addEventListener('change', () => {
            state.executionProfile = value;
            if (value === 'observation') {
                state.labAuthorized = false;
                state.cleanupAuthorized = false;
            }
            updateExecutionProfilePill();
            renderContent();
        });
        const copy = h('div');
        copy.appendChild(h('strong', undefined, title));
        copy.appendChild(h('span', undefined, detail));
        choice.appendChild(radio);
        choice.appendChild(copy);
        impactChoices.appendChild(choice);
    }
    execution.appendChild(impactChoices);
    const capabilities = h('input');
    capabilities.type = 'text';
    capabilities.value = state.capabilities;
    capabilities.placeholder = 'capabilities: http-write,auth-test,command-run';
    capabilities.addEventListener('input', () => { state.capabilities = capabilities.value; });
    capabilities.style.marginTop = '8px';
    execution.appendChild(capabilities);
    const capabilityBox = h('div', 'capability-list');
    capabilityBox.appendChild(h('div', 'workflow-title', state.language === 'ko'
        ? '명시 허용 capability'
        : 'Explicitly allowed capabilities'));
    const capabilityOptions = [
        ['lab-http-request', 'HTTP exploit / PoC request'],
        ['lab-http:get', 'HTTP GET'],
        ['lab-http:post', 'HTTP POST'],
        ['lab-http:put', 'HTTP PUT'],
        ['lab-http:patch', 'HTTP PATCH'],
        ['lab-http:delete', 'HTTP DELETE'],
        ['browser.interact', 'Playwright browser interaction'],
        ['source.read', 'Approved source file read'],
        ['sandbox.run', 'Container sandbox command'],
    ] as const;
    for (const [value, label] of capabilityOptions) {
        const row = h('label', 'capability-option');
        const check = h('input');
        check.type = 'checkbox';
        check.checked = state.approvedCapabilities.includes(value);
        check.disabled = state.executionProfile === 'observation';
        check.addEventListener('change', () => {
            state.approvedCapabilities = check.checked
                ? [...state.approvedCapabilities, value]
                : state.approvedCapabilities.filter((entry) => entry !== value);
        });
        row.appendChild(check);
        row.appendChild(h('span', undefined, `${label} · ${value}`));
        capabilityBox.appendChild(row);
    }
    execution.appendChild(capabilityBox);
    const lab = h('label', 'check');
    const labCheck = h('input');
    labCheck.type = 'checkbox';
    labCheck.checked = state.labAuthorized;
    labCheck.addEventListener('change', () => { state.labAuthorized = labCheck.checked; });
    lab.appendChild(labCheck);
    lab.appendChild(h('span', undefined, state.language === 'ko'
        ? '격리 Lab 대상 소유/서면 승인 및 복구 절차를 확인했습니다'
        : 'I confirmed target ownership, written approval, isolation, and recovery'));
    execution.appendChild(lab);
    const cleanup = h('label', 'check');
    const cleanupCheck = h('input');
    cleanupCheck.type = 'checkbox';
    cleanupCheck.checked = state.cleanupAuthorized;
    cleanupCheck.disabled = state.executionProfile === 'observation';
    cleanupCheck.addEventListener('change', () => { state.cleanupAuthorized = cleanupCheck.checked; });
    cleanup.appendChild(cleanupCheck);
    cleanup.appendChild(h('span', undefined, state.language === 'ko'
        ? 'cleanup / rollback 동작과 검증 방법을 준비했습니다'
        : 'Cleanup / rollback and verification are prepared'));
    execution.appendChild(cleanup);
    const denyAll = h('div', 'risk-warning');
    denyAll.textContent = state.language === 'ko'
        ? '파괴/침투 모드는 전체 허용이 아닙니다. 위에서 체크한 capability와 승인된 scope 안에서만 실행되며, 요청 수·body 크기·시간·redirect와 cleanup이 계속 제한됩니다.'
        : 'Intrusive mode is not allow-all. Only checked capabilities inside the approved scope run, with request/body/time/redirect and cleanup limits.';
    execution.appendChild(denyAll);
    const poc = h('textarea', 'mono market-editor');
    poc.placeholder = JSON.stringify({
        method: 'POST',
        path: '/lab/state',
        body: '{"enable":true}',
        expectedStatus: 200,
        expectedBodyContains: 'enabled',
        cleanupMethod: 'DELETE',
        cleanupPath: '/lab/state',
    }, null, 2);
    poc.value = state.pocJson;
    poc.style.height = '190px';
    poc.addEventListener('input', () => { state.pocJson = poc.value; });
    execution.appendChild(h('label', undefined, '격리 Lab PoC JSON (외부 URL 금지 · 실행은 비활성화 기본)'));
    execution.appendChild(poc);
    content.appendChild(execution);
}

// ---------------- agents ----------------

function renderAgents() {
    const agents = $('#agents');
    const count = $('#agentCount');
    if (count) count.textContent = String(state.agents.length);
    if (!agents) return;
    agents.replaceChildren();

    if (state.agents.length === 0) {
        agents.appendChild(h('div', 'agent-empty', '에이전트가 없습니다.\n+ 버튼으로 추가하세요.'));
        return;
    }

    state.agents.forEach((a, i) => {
        const card = h('div', 'agent-card' + (i === state.selectedAgent ? ' sel' : ''));
        card.addEventListener('click', () => { state.selectedAgent = i; state.agentMenu = null; renderAgents(); });

        card.appendChild(h('span', 'dot'));
        card.appendChild(h('div', 'name', a.name));
        card.appendChild(h('div', 'role', a.role));
        const bindingSummary = ensureAgentModels(a);
        card.appendChild(h('div', 'agent-model-summary',
            `T:${bindingSummary.think.label} · A:${bindingSummary.act.label} · V:${bindingSummary.verify.label}`));
        const more = h('button', 'more', '⋯');
        more.type = 'button';
        more.title = '더보기';
        more.addEventListener('click', (e) => {
            e.stopPropagation();
            state.selectedAgent = i;
            state.agentMenu = state.agentMenu === i ? null : i;
            renderAgents();
        });
        card.appendChild(more);

        if (state.agentMenu === i) {
            const menu = h('div', 'agent-menu');
            const edit = h('button', undefined, state.language === 'ko' ? '⚙ 설정 편집' : '⚙ Edit settings');
            edit.type = 'button';
            edit.addEventListener('click', (e) => {
                e.stopPropagation();
                state.agentMenu = null;
                setNav(4);
            });
            menu.appendChild(edit);
            const del = h('button', undefined, '🗑 에이전트 삭제');
            del.type = 'button';
            del.dataset.act = 'delete';
            del.addEventListener('click', (e) => { e.stopPropagation(); deleteAgent(i); });
            menu.appendChild(del);
            card.appendChild(menu);
        }

        agents.appendChild(card);
    });

    const workflow = h('section', 'workflow-editor');
    const workflowHeader = h('div', 'workflow-header');
    workflowHeader.appendChild(h('div', 'workflow-title', state.language === 'ko' ? 'Agent Workflow' : 'Agent workflow'));
    const settings = h('button', 'icon-btn workflow-settings-btn', '⚙');
    settings.type = 'button';
    settings.title = state.language === 'ko' ? 'Workflow 설정' : 'Workflow settings';
    settings.addEventListener('click', () => {
        void api.openWorkflowEditor({
            steps: state.workflowSteps,
            agents: state.agents.map((agent) => ({ id: agent.id, name: agent.name })),
            maxLoops: state.maxLoops,
        });
    });
    workflowHeader.appendChild(settings);
    workflow.appendChild(workflowHeader);
    workflow.appendChild(h('div', 'workflow-help', state.language === 'ko'
        ? `현재 수행 흐름 · ${state.maxLoops} Loop`
        : `Current flow · ${state.maxLoops} Loop`));
    state.workflowSteps.forEach((step, index) => {
        if (index > 0) workflow.appendChild(h('div', 'workflow-flow-arrow', '↓'));
        const item = h('div', `workflow-flow-item ${step.role}` + (step.enabled === false ? ' disabled' : ''));
        const order = h('span', 'workflow-order', String(index + 1));
        const copy = h('div', 'workflow-flow-copy');
        const agent = state.agents.find((entry) => entry.id === step.agentId);
        copy.appendChild(h('strong', undefined, `${step.role.toUpperCase()} · ${step.label}`));
        copy.appendChild(h('span', undefined, `${agent?.name || 'Agent'} · ${step.enabled === false ? (state.language === 'ko' ? '비활성' : 'disabled') : (state.language === 'ko' ? '실행' : 'enabled')}`));
        item.appendChild(order);
        item.appendChild(copy);
        workflow.appendChild(item);
    });
    agents.appendChild(workflow);
}

function sendAgentChat() {
    const text = state.chatDraft.trim();
    if (!text) return;
    state.chatDraft = '';
    appendAgentMessage('user', text);
    state.goal = state.goal ? `${state.goal}\n\n${text}` : text;
    const tab = activeScanTab();
    if (tab) {
        tab.goal = state.goal;
        tab.draft = '';
    }
    appendAgentMessage('system', state.language === 'ko'
        ? '채팅 작업 목표에 반영했습니다. 실행 요청 시 workflow에 전달됩니다.'
        : 'Added to this chat workspace. The next run request will send it to the workflow.');
}

function handleScanExecution(event: RdScanExecutionEvent) {
    const status = event.status === 'awaiting'
        ? (state.language === 'ko' ? '승인 대기' : 'Awaiting approval')
        : event.status === 'running'
            ? (state.language === 'ko' ? '실행 중' : 'Running')
            : event.status === 'completed'
                ? (state.language === 'ko' ? '완료' : 'Completed')
                : event.status === 'denied'
                    ? (state.language === 'ko' ? '거부됨' : 'Denied')
                    : (state.language === 'ko' ? '실패' : 'Failed');
    appendAgentMessage(
        'execution',
        `${status} · ${event.mode.toUpperCase()} · ${event.risk}\nTool: ${event.tool}\nLoop: ${event.loop} / Step: ${event.step}\n${JSON.stringify(event.arguments, null, 2)}${event.error ? `\n${event.error}` : ''}`,
        state.runningScanTabId,
    );
    if (event.status === 'awaiting') state.pendingExecution = event;
    else if (state.pendingExecution?.id === event.id) state.pendingExecution = null;
    renderContent();
}

async function respondToExecution(approved: boolean) {
    const pending = state.pendingExecution;
    if (!pending) return;
    const result = await api.respondToExecution(pending.id, approved);
    if (!result.ok) {
        appendAgentMessage('system', state.language === 'ko'
            ? 'Execute 응답을 실행기에 전달하지 못했습니다.'
            : 'Could not send the execution response to the worker.');
        return;
    }
    state.pendingExecution = null;
    appendAgentMessage('execution', approved
        ? `${pending.tool} · ${state.language === 'ko' ? '사용자 실행 승인' : 'Approved by user'}`
        : `${pending.tool} · ${state.language === 'ko' ? '사용자 실행 거부' : 'Denied by user'}`);
    renderContent();
}

function addAgent() {
    const agent: RdAgent = {
        id: state.nextAgentId++,
        name: `에이전트 ${state.nextAgentId - 1}`,
        role: 'multi-model security agent',
        systemPrompt: DEFAULT_AGENT_SYSTEM_PROMPT,
        safetyPolicy: DEFAULT_AGENT_SAFETY_POLICY,
        model: 'role-based models',
        enabled: true,
    };
    agent.models = defaultModelBindings();
    state.agents.push(agent);
    state.selectedAgent = state.agents.length - 1;
    state.agentMenu = null;
    void api.saveAgentProfiles(runtimeAgents());
    setNav(4);
}

function deleteAgent(i: number) {
    state.agents.splice(i, 1);
    if (state.agents.length === 0) state.selectedAgent = -1;
    else if (state.selectedAgent >= state.agents.length) state.selectedAgent = state.agents.length - 1;
    state.agentMenu = null;
    renderAgents();
}

function currentScenario(): RdScenario | null {
    if (!state.scenarioPicked) return null;
    if (state.scenarios.length === 0) return null;
    const i = Math.max(0, Math.min(state.scenarioIndex, state.scenarios.length - 1));
    return state.scenarios[i];
}

// ---------------- scan ----------------

function updateRunButtons() {
    const pill = $('#statePill');
    if (pill) {
        pill.textContent = state.running ? t('running') : t('waiting');
        pill.classList.toggle('running', state.running);
    }
    renderWorkspaceChrome();

}

function toggleAgentPanel(force?: boolean) {
    const app = $('#app');
    if (!app) return;
    const narrow = window.matchMedia('(max-width: 980px)').matches;
    const open = force ?? (narrow
        ? !app.classList.contains('agents-open')
        : app.classList.contains('agents-collapsed'));
    if (narrow) {
        app.classList.toggle('agents-open', open);
        app.classList.remove('agents-collapsed');
    } else {
        app.classList.toggle('agents-collapsed', !open);
        app.classList.remove('agents-open');
    }
    localStorage.setItem('rd-agent-panel', open ? 'open' : 'closed');
    const toggle = $('#toggleAgents');
    if (toggle) {
        toggle.setAttribute('aria-pressed', String(open));
        toggle.title = open ? 'Agent 패널 숨기기' : 'Agent 패널 표시';
        toggle.classList.toggle('is-closed', !open);
    }
}

function wireAgentPanelScroll() {
    const right = $('.right');
    if (!right || right.dataset.scrollWired === 'true') return;
    right.dataset.scrollWired = 'true';
    right.addEventListener('wheel', (event) => {
        const panel = $('.agents');
        if (!panel || panel.scrollHeight <= panel.clientHeight) return;
        const previous = panel.scrollTop;
        panel.scrollTop += event.deltaY;
        if (panel.scrollTop !== previous) event.preventDefault();
    }, { passive: false, capture: true });
}

async function runScan() {
    if (!state.scanConfigured) {
        state.scanModal = true;
        renderContent();
        return;
    }
    if (state.running) return;
    const activeAgent = state.selectedAgent >= 0 ? state.agents[state.selectedAgent] : undefined;
    if (!activeAgent || !hasRunnableModel(activeAgent)) { log('선택한 에이전트의 Think / Act / Verify 모델을 모두 설정하세요.'); return; }
    if (!state.authorized) { log('승인된 대상 테스트 확인이 필요합니다 (authorized).'); return; }
    if (state.executionProfile !== 'observation' && !state.labAuthorized) {
        log('제어 검증/침투 Lab 실행에는 별도 위험 승인(labAuthorized)이 필요합니다.');
        return;
    }
    if (state.executionProfile !== 'observation' && !state.cleanupAuthorized) {
        log('제어 검증/침투 Lab 실행에는 cleanup·rollback 확인이 필요합니다.');
        return;
    }

    const target = state.target.trim();
    const scope = state.scope.trim();

    // immediate feedback; C++ re-checks authoritatively
    if (state.targetCategory === 'web' || state.targetCategory === 'api') {
        const check = await api.checkSafety({ target, scope, authorized: state.authorized });
        if (!check.ok) { log('안전 정책 차단: ' + (check.error ?? '')); return; }
    } else if (!target.trim() || !scope.trim()) {
        log(state.language === 'ko' ? '로컬 대상과 승인 scope를 모두 입력하세요.' : 'Enter both the local target and approved scope.');
        return;
    }

    const scenario = currentScenario();
    if (!scenario) { log('먼저 시나리오를 선택하세요.'); return; }

    const agent = state.selectedAgent >= 0 && state.selectedAgent < state.agents.length
        ? state.agents[state.selectedAgent] : null;

    state.running = true;
    const activeTab = activeScanTab();
    if (activeTab) {
        activeTab.status = 'running';
        state.runningScanTabId = activeTab.id;
    }
    updateRunButtons();
    log(`${state.executionProfile} 프로파일 + ${agent?.name ?? 'agent'} 실행 중... (중지 가능)`);
    appendAgentMessage('system', `${state.executionProfile} · ${agent?.name || 'agent'} · ${scenario.title}`);

    const res = await api.scan({
        gguf: state.gguf,
        target,
        scope,
        scenarioId: scenario.id,
        authorized: state.authorized,
        agentId: agent ? `agent-${agent.id}` : 'agent-1',
        maxTokens: 256,
        maxLoops: state.maxLoops,
        approvalMode: state.approvalMode,
        entryMode: state.entryMode,
        goal: state.goal,
        language: state.language,
        targetCategory: state.targetCategory,
        executionProfile: state.executionProfile,
        labAuthorized: state.labAuthorized,
        capabilities: [...new Set([
            ...state.capabilities.split(',').map((entry) => entry.trim()).filter(Boolean),
            ...state.approvedCapabilities,
        ])],
        agents: runtimeAgents(),
        workflow: state.workflowSteps,
        poc: state.executionProfile !== 'observation' && state.pocJson.trim()
            ? JSON.parse(state.pocJson)
            : undefined,
    });
    if (!res.started) {
        state.running = false;
        if (activeTab) activeTab.status = 'failed';
        state.runningScanTabId = null;
        updateRunButtons();
        log('시작 실패: ' + (res.error ?? ''));
    }
}

function onScanDone(result: RdScanResult) {
    state.running = false;
    state.pendingExecution = null;
    const activeTab = state.scanTabs.find((tab) => tab.id === state.runningScanTabId) || activeScanTab();
    if (activeTab) activeTab.status = result.ok ? 'completed' : 'failed';
    updateRunButtons();
    if (!result.ok) { log('실패: ' + (result.error ?? '')); return; }
    const roleOutputs = result.role_outputs as Record<string, string> | undefined;
    if (roleOutputs) {
        for (const [role, output] of Object.entries(roleOutputs)) {
            appendAgentMessage('assistant', `${role}\n${output}`, activeTab?.id || state.activeScanTabId);
        }
    }
    if (result.poc_evidence) appendAgentMessage('evidence', JSON.stringify(result.poc_evidence, null, 2), activeTab?.id || state.activeScanTabId);
    state.lastFindings = (result.findings as RdFinding[]) ?? [];
    state.lastReportDir = (result.report_dir as string) ?? '';
    state.lastOutput = (result.output as string) ?? '';
    log(`완료 (API 없음, 증거 기반 + 검증기). Findings: ${result.finding_count ?? 0}`);
    if (result.exit_code === 1) {
        log(`CI gate matched ${result.gated_finding_count ?? 0} finding(s); CLI exit ${result.exit_code}.`);
    }
    if (state.lastReportDir) log('Report: ' + state.lastReportDir);
    if (result.output) log('\n' + result.output);
    if (result.findings_markdown) log('\n--- findings markdown ---\n' + result.findings_markdown);
    state.lastRunId = (result.run_id as string) ?? state.lastRunId;
    state.runningScanTabId = null;
    void refreshRunHistory(state.nav === 2);
}

async function cancelScan() {
    await api.cancelScan();
    state.pendingExecution = null;
    const tab = state.scanTabs.find((entry) => entry.id === state.runningScanTabId);
    if (tab) tab.status = 'waiting';
    log('중지 요청됨. llama.cpp 호출 사이에서 취소합니다...');
    renderWorkspaceChrome();
}

// ---------------- theme ----------------

function setTheme(theme: 'dark' | 'light') {
    state.theme = theme;
    document.documentElement.setAttribute('data-theme', theme);
    try { localStorage.setItem('rd-theme', theme); } catch { /* ignore */ }
    if (state.nav === 3) renderContent();
}

function applyStaticLanguage() {
    document.querySelectorAll('.nav-item').forEach((element) => {
        const nav = Number((element as HTMLElement).dataset.nav);
        const label = element.querySelector('.lbl');
        if (!label) return;
        label.textContent = [t('scan'), t('models'), t('reports'), t('market'), t('settings')][nav] || label.textContent;
    });
    const agentTitle = document.querySelector('.right-title');
    if (agentTitle?.firstChild) agentTitle.firstChild.textContent = `${t('agents').toUpperCase()} `;
    updateExecutionProfilePill();
}

async function refreshUpdateShortcut() {
    const button = $('#updateShortcut') as HTMLButtonElement | null;
    if (!button) return;
    const status = await api.appUpdateStatus();
    button.hidden = !status.available || !status.url;
    if (!status.available || !status.url) return;
    button.title = state.language === 'ko'
        ? `업데이트 가능 · v${status.latestVersion}`
        : `Update available · v${status.latestVersion}`;
    button.textContent = 'Update';
    button.setAttribute('aria-label', button.title);
    button.onclick = () => { void api.openAppUpdate(status.url!); };
}

function updateExecutionProfilePill() {
    const pill = $('#profilePill');
    if (!pill) return;
    const labels = state.language === 'ko'
        ? {
            observation: '비파괴 · GET/HEAD/OPTIONS',
            'controlled-validation': '제어 검증 · POST/PUT/PATCH',
            'intrusive-lab': '파괴/침투 Lab · 격리 필수',
        }
        : {
            observation: 'Non-destructive · GET/HEAD/OPTIONS',
            'controlled-validation': 'Controlled validation · POST/PUT/PATCH',
            'intrusive-lab': 'Destructive/Intrusive Lab · isolated',
        };
    pill.textContent = labels[state.executionProfile];
    pill.classList.toggle('pill-danger', state.executionProfile === 'intrusive-lab');
}

// ---------------- splitter ----------------

function wireSplitter() {
    const splitter = $('#splitter');
    const app = $('#app');
    if (!splitter || !app) return;
    let dragging = false;
    splitter.addEventListener('pointerdown', (e) => {
        dragging = true;
        splitter.setPointerCapture((e as PointerEvent).pointerId);
    });
    splitter.addEventListener('pointermove', (e) => {
        if (!dragging) return;
        const rect = app.getBoundingClientRect();
        const rightW = rect.right - (e as PointerEvent).clientX;
        const clamped = Math.max(240, Math.min(460, rightW));
        app.style.setProperty('--right-w', `${clamped}px`);
    });
    splitter.addEventListener('pointerup', () => { dragging = false; });
    splitter.addEventListener('pointercancel', () => { dragging = false; });
}

// ---------------- init ----------------

async function init() {
    const savedLanguage = localStorage.getItem('rd-language');
    if (savedLanguage === 'en' || savedLanguage === 'ko') {
        state.language = savedLanguage;
        document.documentElement.lang = savedLanguage;
    }
    applyStaticLanguage();
    // close scenario dropdown on outside click
    document.addEventListener('click', () => {
        if (state.scenarioOpen) { state.scenarioOpen = false; renderContent(); }
        if (state.chatTaskMenuOpen) { state.chatTaskMenuOpen = false; renderChatTaskMenu(); }
    });

    document.querySelectorAll('.nav-item').forEach((el) => {
        el.addEventListener('click', () => setNav(Number((el as HTMLElement).dataset.nav)));
    });
    $('#addAgent')?.addEventListener('click', addAgent);
    $('#toggleAgents')?.addEventListener('click', () => toggleAgentPanel());
    wireAgentPanelScroll();
    $('#runningChatShortcut')?.addEventListener('click', () => {
        const running = state.scanTabs.find((tab) => tab.status === 'running');
        const target = running || activeScanTab() || state.scanTabs[0];
        if (!target) return;
        setNav(0);
        activateScanTab(target.id);
    });
    $('#chatTaskMenuToggle')?.addEventListener('click', (event) => {
        event.stopPropagation();
        state.chatTaskMenuOpen = !state.chatTaskMenuOpen;
        renderChatTaskMenu();
    });
    if (window.matchMedia('(min-width: 1000px)').matches) {
        toggleAgentPanel(localStorage.getItem('rd-agent-panel') !== 'closed');
    } else {
        toggleAgentPanel(false);
    }

    api.onScanProgress((line) => log(line));
    api.onScanExecution(handleScanExecution);
    api.onScanDone((result) => onScanDone(result));
    api.onHfDownloadProgress(handleHfDownloadProgress);
    api.onWorkflowUpdated((workflowState) => {
        state.workflowSteps = workflowState.steps.map((step) => ({ ...step }));
        state.maxLoops = Math.max(1, Math.min(8, workflowState.maxLoops));
        saveActiveScanTab();
        renderAgents();
        renderWorkspaceChrome();
    });

    wireSplitter();

    try {
        const saved = localStorage.getItem('rd-theme');
        if (saved === 'light' || saved === 'dark') setTheme(saved); else setTheme('dark');
    } catch { setTheme('dark'); }

    state.redTelemetry = await api.redTelemetryEnabled();
    void refreshUpdateShortcut();
    const profiles = await api.modelProfiles();
    state.modelProfiles = profiles.profiles || [];
    const savedAgents = await api.loadAgentProfiles();
    if (savedAgents.agents.length) {
        state.agents = savedAgents.agents.map((agent, index) => ({
            ...agent,
            model: agent.models?.act ? `${agent.models.act.label}` : 'role-based models',
            id: agent.id || index + 1,
        }));
        state.nextAgentId = Math.max(1, ...state.agents.map((agent) => agent.id)) + 1;
        state.selectedAgent = Math.min(state.selectedAgent, state.agents.length - 1);
    }
    await refreshRedState();
    await refreshRunHistory();
    if (state.redItems[0] && !state.redDetail) void selectRedItem(state.redItems[0].id);

    // scenarios from C++ core
    try {
        const res = await api.scenarios();
        state.scenarios = res.scenarios ?? [];
        if (state.scenarioIndex >= state.scenarios.length) state.scenarioIndex = 0;
    } catch (e) {
        window.__rd_errors.push('scenarios: ' + String(e));
    }

    renderContent();
    renderAgents();
    updateRunButtons();
}

void init();
