// Shared contracts between Electron main, preload, and renderer.
// The C++ core (red-dokebi-cli) re-enforces safety; these types are only UI shape.

export interface Scenario {
    id: string;
    title: string;
    summary: string;
    description: string;
    why_it_matters: string;
    category: string;
    check: string;
    interpretation: string;
    remediation: string;
    notes: string;
    brief: string;
    enabled: boolean;
    non_destructive: boolean;
    look_for: string[];
    false_positives: string[];
    keywords: string[];
    tags: string[];
}

export interface Finding {
    id: string;
    title: string;
    severity: string;
    confidence: string;
    category: string;
    cwe: string[];
    target: string;
    claim: string;
    stage: 'candidate' | 'verified';
    evidence: {
        tool: string;
        kind: string;
        observed: string;
        raw_excerpt: string;
        replay?: ReplayExchange[];
    };
    verification: {
        status: string;
        criterion: string;
        expected_status_matched?: boolean | null;
        expected_body_matched?: boolean | null;
        state_change_observed?: boolean | null;
        unsupported_claims: string[];
    };
    reproduction: string[];
    remediation: string;
    references: string[];
    module: string;
}

export interface ReplayExchange {
    step: number;
    label: string;
    request: Record<string, unknown>;
    response: Record<string, unknown>;
}

export interface CliResult<T = unknown> {
    ok: boolean;
    kind?: string;
    error?: string;
    [key: string]: unknown;
}

export interface SafetyCheckResult extends CliResult {
    message?: string;
}

export interface ScanRequest {
    targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source';
    gguf: string;
    target: string;
    scope: string;
    scenarioId: string;
    authorized: boolean;
    agentId?: string;
    maxTokens?: number;
    maxLoops?: number;
    approvalMode?: 'ask' | 'bypass';
    entryMode?: 'recon' | 'scenario';
    goal?: string;
    language?: 'ko' | 'en';
    reportDir?: string;
    executionProfile?: ExecutionProfile;
    labAuthorized?: boolean;
    capabilities?: string[];
    agents?: AgentRuntimeProfile[];
    poc?: {
        method: string;
        path: string;
        headers?: Record<string, string>;
        body?: string;
        expectedStatus: number;
        expectedBodyContains?: string;
        cleanupMethod?: string;
        cleanupPath?: string;
    };
    workflow?: WorkflowStep[];
    runId?: string;
    checkpointDir?: string;
    resumeFrom?: string;
    outputFormat?: 'json' | 'text' | 'command' | 'sarif';
    failOnSeverity?: 'info' | 'low' | 'medium' | 'high' | 'critical';
    failOnConfidence?: 'low' | 'medium' | 'high';
    failOnStage?: 'candidate' | 'verified' | 'all';
}

export type ExecutionProfile = 'observation' | 'controlled-validation' | 'intrusive-lab';
export type AgentRuntimeRole = 'think' | 'act' | 'verify';

export interface ModelBinding {
    id: string;
    label: string;
    kind: 'hf-gguf' | 'openai-compatible';
    ggufPath?: string;
    baseUrl?: string;
    model?: string;
    maxContextTokens?: number;
    hasToken?: boolean;
}

export interface AgentRuntimeProfile {
    id: number;
    name: string;
    role: string;
    systemPrompt?: string;
    safetyPolicy?: string;
    enabled: boolean;
    models: Record<AgentRuntimeRole, ModelBinding>;
    maxLoops?: number;
    maxRetries?: number;
    goal?: string;
    language?: 'ko' | 'en';
    targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source';
}

export interface WorkflowStep {
    id: string;
    role: AgentRuntimeRole;
    agentId: number;
    label: string;
    instruction?: string;
    enabled?: boolean;
    maxLoops?: number;
    maxRetries?: number;
}

export interface ScanResult extends CliResult {
    scenario_source?: string;
    output?: string;
    observation?: string;
    findings?: Finding[];
    finding_count?: number;
    report_dir?: string;
    findings_markdown?: string;
    verified_finding_count?: number;
    run_id?: string;
    report_json?: string;
    report_markdown?: string;
    report_sarif?: string;
    resume?: ResumeMetadata;
    candidate_findings?: Finding[];
    candidate_finding_count?: number;
    verified_findings?: Finding[];
    exit_code?: number;
    exit_status?: 'passed' | 'findings';
    gated_finding_count?: number;
    gated_findings?: Finding[];
}

export interface ScanExecutionEvent {
    id: string;
    status: 'awaiting' | 'running' | 'completed' | 'denied' | 'failed';
    mode: 'ask' | 'bypass';
    risk: 'controlled' | 'intrusive' | 'mcp';
    tool: string;
    arguments: Record<string, unknown>;
    loop: number;
    step: number;
    ok?: boolean;
    error?: string;
}

export interface WorkflowProgressEvent {
    loop: number;
    step: number;
    iteration: number;
    role: AgentRuntimeRole;
    status: 'running' | 'completed' | 'failed';
}

export interface WorkflowEditorState {
    steps: WorkflowStep[];
    agents: Array<{ id: number; name: string }>;
    maxLoops: number;
}

export interface AgentEditorState {
    agent: AgentRuntimeProfile;
    profiles: ModelBinding[];
    defaultMaxLoops: number;
}

export interface ResumeMetadata {
    run_id: string;
    checkpoint_path: string;
    phase: string;
    resumed: boolean;
    resumable: boolean;
}

export interface RunSessionMetadata {
    runId: string;
    status: 'running' | 'completed' | 'failed' | 'cancelled';
    phase: string;
    target: string;
    scenarioId: string;
    reportDir: string;
    checkpointPath?: string;
    startedAt: string;
    updatedAt: string;
    findingCount?: number;
    verifiedFindingCount?: number;
    resumable: boolean;
}

export interface SafetyCheckRequest {
    target: string;
    scope: string;
    authorized: boolean;
}

export interface ModelInfoResult extends CliResult {
    is_gguf?: boolean;
    size_bytes?: number;
    path?: string;
}

export interface CliInfo {
    cliPath: string;
    cliExists: boolean;
    scenariosFile: string;
    scenariosFileExists: boolean;
    repoRoot: string;
    modelsDir: string;
    platform: string;
}

// ---- Hugging Face GGUF browser (Electron main, TS) ----

export interface HfModel {
    id: string; // owner/repo
    author?: string;
    downloads?: number;
    likes?: number;
    createdAt?: string;
    lastModified?: string;
    ggufFiles?: number;
}

export interface HfFileEntry {
    type: 'file' | 'directory';
    path: string;
    size?: number; // bytes, shown BEFORE download
    isGguf?: boolean;
}

export interface HfDownloadResult {
    ok: boolean;
    error?: string;
    path?: string;
    bytes?: number;
}

export interface AppUpdateStatus {
    available: boolean;
    currentVersion: string;
    latestVersion?: string;
    url?: string;
    error?: string;
}

export interface HfDownloadProgress {
    repo: string;
    file: string;
    bytes: number;
    total?: number;
    percent?: number;
    status?: 'downloading' | 'completed' | 'cancelled';
}

export interface HfSearchResult {
    ok: boolean;
    error?: string;
    models: HfModel[];
}

export interface HfTreeResult {
    ok: boolean;
    error?: string;
    repo: string;
    entries: HfFileEntry[];
}

export interface Agent {
    id: number;
    name: string;
    role: string;
    model: string;
    enabled: boolean;
    models?: Record<AgentRuntimeRole, ModelBinding>;
    maxLoops?: number;
    goal?: string;
    language?: 'ko' | 'en';
    targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source';
}

export interface RedModelRef {
    required?: boolean;
    provider: 'huggingface';
    repository: string;
    revision: string;
    file: string;
    sizeBytes?: number;
    license?: string;
    sha256?: string;
}

export interface RedMarketPackage {
    schemaVersion?: number;
    id?: string;
    title: string;
    summary: string;
    kind: 'scenario' | 'playbook' | 'skill' | 'model';
    semver: string;
    category: string;
    riskClass: 'low' | 'medium' | 'high';
    executionProfile: 'observation' | 'controlled-validation' | 'intrusive-lab';
    capabilities: string[];
    tags: string[];
    scenarioXml: string;
    aiDescription: {
        purpose: string;
        preconditions: string[];
        expectedObservations: string[];
        safetyBoundary: string;
        falsePositives: string[];
    };
    poc?: { file: string; language: string; executionMode: 'manual-reviewed' | 'isolated-lab'; source: string } | null;
    model?: RedModelRef | null;
    agent?: { id?: string; name: string; role: string; prompt: string; scenarioIds: string[]; maxTokens: number; maxLoops?: number; goal?: string; language?: 'ko' | 'en'; targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source' } | null;
    localValidation?: { validated: boolean; appVersion: string; outcome: string; findingCount: number; durationMs: number } | null;
}

export interface RedCatalogItem {
    id: string;
    slug: string;
    kind: string;
    title: string;
    summary: string;
    publisherName: string;
    tags: string[];
    riskClass: string;
    status: string;
    currentVersion: number;
    downloadCount: number;
    likeCount: number;
    commentCount: number;
    liked: boolean;
    owner?: boolean;
    averageRating: number | null;
    ratingCount: number;
    publishedAt: string | null;
}

export interface RedCatalogDetail {
    item: RedCatalogItem & { manifest: RedMarketPackage; packageSha256: string; automatedCheckedAt: string | null };
    comments: Array<{ id: string; username: string; body: string; createdAt: string; parentId: string | null }>;
    metrics: {
        days: number;
        uniqueInstalls: number;
        versions: Array<{ version: number; sample: number; successRate: number | null; counts: Record<string, number> }>;
    };
}

export interface RedInstalledPackage {
    itemId: string;
    version: number;
    package: RedMarketPackage;
    installedAt: string;
    modelPath?: string;
}

export interface RedAuthStatus {
    connected: boolean;
    username?: string;
    pending?: boolean;
    userCode?: string;
}

export interface RedManager {
    userId: string;
    username: string;
    role: string;
    acceptedAt: string | null;
    removable: boolean;
}

// ---- the API exposed on window.redDokebi via preload ----

export interface RedDokebiApi {
    cliInfo(): Promise<CliInfo>;
    appUpdateStatus(): Promise<AppUpdateStatus>;
    openAppUpdate(url: string): Promise<{ ok: boolean }>;
    scenarios(): Promise<CliResult & { scenarios?: Scenario[]; count?: number }>;
    checkSafety(req: SafetyCheckRequest): Promise<SafetyCheckResult>;
    scan(req: ScanRequest): Promise<{ started: boolean; runId?: string; error?: string }>;
    cancelScan(): Promise<{ cancelled: boolean }>;
    respondToExecution(id: string, approved: boolean): Promise<{ ok: boolean }>;
    openWorkflowEditor(state: WorkflowEditorState): Promise<{ ok: boolean }>;
    onWorkflowUpdated(cb: (state: WorkflowEditorState) => void): () => void;
    saveWorkflowEditor(state: WorkflowEditorState): Promise<{ ok: boolean }>;
    onWorkflowEditorInit(cb: (state: WorkflowEditorState) => void): () => void;
    openAgentEditor(state: AgentEditorState): Promise<{ ok: boolean }>;
    saveAgentEditor(state: AgentEditorState): Promise<{ ok: boolean }>;
    onAgentEditorInit(cb: (state: AgentEditorState) => void): () => void;
    onAgentUpdated(cb: (state: AgentEditorState) => void): () => void;
    onScanProgress(cb: (line: string) => void): () => void;
    onScanExecution(cb: (event: ScanExecutionEvent) => void): () => void;
    onWorkflowProgress(cb: (event: WorkflowProgressEvent) => void): () => void;
    onScanDone(cb: (result: ScanResult) => void): () => void;
    listRunSessions(): Promise<{ ok: boolean; sessions: RunSessionMetadata[] }>;
    resumeRun(runId: string): Promise<{ started: boolean; runId?: string; error?: string }>;
    modelInfo(gguf: string): Promise<ModelInfoResult>;
    pickGguf(): Promise<string | null>;
    openReportsDir(dir?: string): Promise<void>;
    hfSearch(query: string): Promise<HfSearchResult>;
    hfTree(repo: string): Promise<HfTreeResult>;
    hfDownload(repo: string, file: string, sizeBytes?: number): Promise<HfDownloadResult>;
    hfDownloadCancel(repo: string, file: string): Promise<{ cancelled: boolean }>;
    onHfDownloadProgress(cb: (progress: HfDownloadProgress) => void): () => void;
    listLocalModels(): Promise<{ ok: boolean; models: { path: string; size: number; deletable: boolean }[] }>;
    deleteLocalModel(filePath: string): Promise<{ ok: boolean; error?: string }>;
    redAuthStart(): Promise<{ ok: boolean; userCode?: string; verificationUri?: string; error?: string }>;
    redAuthPoll(): Promise<{ ok: boolean; status: string; error?: string }>;
    redAuthStatus(): Promise<RedAuthStatus>;
    redAuthLogout(): Promise<{ ok: boolean }>;
    redCatalog(q?: string): Promise<{ ok: boolean; items: RedCatalogItem[]; error?: string }>;
    redCatalogDetail(id: string): Promise<{ ok: boolean; detail?: RedCatalogDetail; error?: string }>;
    redInstall(id: string, version: number): Promise<{ ok: boolean; installed?: RedInstalledPackage; error?: string; findings?: string[] }>;
    saveScenario(scenario: Scenario): Promise<{ ok: boolean; error?: string }>;
    redInstalled(): Promise<{ ok: boolean; packages: RedInstalledPackage[] }>;
    redDownloadModel(itemId: string): Promise<HfDownloadResult>;
    redPublish(pkg: RedMarketPackage): Promise<{ ok: boolean; id?: string; version?: number; status?: string; findings?: string[]; error?: string }>;
    redTelemetry(enabled: boolean): Promise<{ ok: boolean; enabled: boolean }>;
    redTelemetryEnabled(): Promise<boolean>;
    redManagers(itemId: string): Promise<{ ok: boolean; managers: RedManager[]; error?: string }>;
    redAddManager(itemId: string, username: string): Promise<{ ok: boolean; manager?: RedManager; error?: string }>;
    redRemoveManager(itemId: string, userId: string): Promise<{ ok: boolean; error?: string }>;
    modelProfiles(): Promise<{ ok: boolean; profiles: ModelBinding[]; error?: string }>;
    saveModelProfile(profile: ModelBinding & { apiToken?: string }): Promise<{ ok: boolean; profile?: ModelBinding; error?: string }>;
    deleteModelProfile(id: string): Promise<{ ok: boolean }>;
    saveAgentProfiles(agents: AgentRuntimeProfile[]): Promise<{ ok: boolean }>;
    loadAgentProfiles(): Promise<{ ok: boolean; agents: AgentRuntimeProfile[] }>;
}

declare global {
    interface Window {
        redDokebi: RedDokebiApi;
    }
}
