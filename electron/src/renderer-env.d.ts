// Global (non-module) ambient types for the classic-script renderer.
// renderer.ts is intentionally NOT a module so tsc emits no `exports` wrapper.

interface RdScenario {
    id: string; title: string; summary: string; description: string; why_it_matters: string;
    category: string; check: string; interpretation: string; remediation: string; notes: string;
    brief: string; enabled: boolean; non_destructive: boolean;
    look_for: string[]; false_positives: string[]; keywords: string[]; tags: string[];
}

interface RdFinding {
    id: string; title: string; severity: string; confidence: string; category: string;
    cwe: string[]; target: string;
    claim: string; stage: 'candidate' | 'verified';
    evidence: { tool: string; kind: string; observed: string; raw_excerpt: string; replay?: Array<{ step: number; label: string; request: Record<string, unknown>; response: Record<string, unknown> }> };
    verification: { status: string; criterion: string; expected_status_matched?: boolean | null; expected_body_matched?: boolean | null; state_change_observed?: boolean | null; unsupported_claims: string[] };
    reproduction: string[]; remediation: string; references: string[]; module: string;
}

interface RdRunSession {
    runId: string; status: 'running' | 'completed' | 'failed' | 'cancelled'; phase: string;
    target: string; scenarioId: string; reportDir: string; checkpointPath?: string;
    startedAt: string; updatedAt: string; findingCount?: number; verifiedFindingCount?: number;
    resumable: boolean;
}

interface RdModelBinding {
    id: string; label: string; kind: 'hf-gguf' | 'openai-compatible';
    ggufPath?: string; baseUrl?: string; model?: string; maxContextTokens?: number; hasToken?: boolean;
}
interface RdAgent {
    id: number; name: string; role: string; model: string; enabled: boolean;
    systemPrompt?: string;
    safetyPolicy?: string;
    models?: Record<'think' | 'act' | 'verify', RdModelBinding>;
    maxLoops?: number;
    maxRetries?: number;
    goal?: string;
    language?: 'ko' | 'en';
    targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source';
}
interface RdRedPackage {
    schemaVersion?: number; id?: string; title: string; summary: string;
    kind: 'scenario' | 'playbook' | 'skill' | 'model'; semver: string; category: string;
    riskClass: 'low' | 'medium' | 'high'; executionProfile: 'observation' | 'controlled-validation' | 'intrusive-lab'; capabilities: string[]; tags: string[]; scenarioXml: string;
    aiDescription: {
        purpose: string; preconditions: string[]; expectedObservations: string[];
        safetyBoundary: string; falsePositives: string[];
    };
    poc?: { file: string; language: string; executionMode: 'manual-reviewed' | 'isolated-lab'; source: string } | null;
    model?: { required?: boolean; provider: 'huggingface'; repository: string; revision: string; file: string; sizeBytes?: number; license?: string; sha256?: string } | null;
    agent?: { id?: string; name: string; role: string; prompt: string; scenarioIds: string[]; maxTokens: number; maxLoops?: number; goal?: string; language?: 'ko' | 'en'; targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source' } | null;
    localValidation?: { validated: boolean; appVersion: string; outcome: string; findingCount: number; durationMs: number } | null;
}
interface RdRedItem {
    id: string; slug: string; kind: string; title: string; summary: string; publisherName: string;
    tags: string[]; riskClass: string; status: string; currentVersion: number; downloadCount: number;
    likeCount: number; commentCount: number; liked: boolean; publishedAt: string | null;
    owner?: boolean;
    averageRating: number | null; ratingCount: number; myRating?: number | null;
}
interface RdRedInstalled {
    itemId: string; version: number; package: RdRedPackage; installedAt: string; modelPath?: string;
}
interface RdRedManager { userId: string; username: string; role: string; acceptedAt: string | null; removable: boolean; }

interface RdCliResult { ok: boolean; kind?: string; error?: string; [k: string]: unknown; }

interface RdScanRequest {
    targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source';
    gguf: string; target: string; scope: string; scenarioId: string; authorized: boolean;
    agentId?: string; maxTokens?: number; reportDir?: string;
    maxLoops?: number; goal?: string; language?: 'ko' | 'en';
    approvalMode?: 'ask' | 'bypass';
    entryMode?: 'recon' | 'scenario';
    executionProfile?: 'observation' | 'controlled-validation' | 'intrusive-lab';
    labAuthorized?: boolean; capabilities?: string[];
    agents?: Array<{ id: number; name: string; role: string; enabled: boolean; models: Record<'think' | 'act' | 'verify', RdModelBinding> }>;
    poc?: { method: string; path: string; headers?: Record<string, string>; body?: string; expectedStatus: number; expectedBodyContains?: string; cleanupMethod?: string; cleanupPath?: string };
    workflow?: Array<{ id: string; role: 'think' | 'act' | 'verify'; agentId: number; label: string; instruction?: string; enabled?: boolean; maxLoops?: number; maxRetries?: number }>;
    runId?: string; checkpointDir?: string; resumeFrom?: string;
    outputFormat?: 'json' | 'text' | 'command' | 'sarif';
    failOnSeverity?: 'info' | 'low' | 'medium' | 'high' | 'critical';
    failOnConfidence?: 'low' | 'medium' | 'high';
    failOnStage?: 'candidate' | 'verified' | 'all';
}

interface RdScanResult extends RdCliResult {
    scenario_source?: string; output?: string; observation?: string;
    findings?: RdFinding[]; finding_count?: number; report_dir?: string; findings_markdown?: string;
    role_outputs?: Record<string, string>; poc_evidence?: unknown;
    verified_finding_count?: number; run_id?: string;
    report_json?: string; report_markdown?: string; report_sarif?: string;
    resume?: { run_id: string; checkpoint_path: string; phase: string; resumed: boolean; resumable: boolean };
    candidate_findings?: RdFinding[]; candidate_finding_count?: number; verified_findings?: RdFinding[];
    exit_code?: number; exit_status?: 'passed' | 'findings'; gated_finding_count?: number;
    gated_findings?: RdFinding[];
}

interface RdScanExecutionEvent {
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

interface RdWorkflowProgressEvent {
    loop: number; step: number; iteration: number;
    role: 'think' | 'act' | 'verify';
    status: 'running' | 'completed' | 'failed';
}

interface RdHfModel { id: string; author?: string; downloads?: number; likes?: number; createdAt?: string; lastModified?: string; ggufFiles?: number; }
interface RdHfFileEntry { type: 'file' | 'directory'; path: string; size?: number; isGguf?: boolean; }
interface RdHfDownloadProgress { repo: string; file: string; bytes: number; total?: number; percent?: number; status?: 'downloading' | 'completed' | 'cancelled'; }

interface RdRedDokebiApi {
    cliInfo(): Promise<unknown>;
    appUpdateStatus(): Promise<{ available: boolean; currentVersion: string; latestVersion?: string; url?: string; error?: string }>;
    openAppUpdate(url: string): Promise<{ ok: boolean }>;
    scenarios(): Promise<RdCliResult & { scenarios?: RdScenario[]; count?: number }>;
    checkSafety(req: { target: string; scope: string; authorized: boolean }): Promise<RdCliResult & { message?: string }>;
    scan(req: RdScanRequest): Promise<{ started: boolean; runId?: string; error?: string }>;
    cancelScan(): Promise<{ cancelled: boolean }>;
    respondToExecution(id: string, approved: boolean): Promise<{ ok: boolean }>;
    openWorkflowEditor(state: { steps: Array<{ id: string; role: 'think' | 'act' | 'verify'; agentId: number; label: string; instruction?: string; enabled?: boolean }>; agents: Array<{ id: number; name: string }>; maxLoops: number }): Promise<{ ok: boolean }>;
    onWorkflowUpdated(cb: (state: { steps: Array<{ id: string; role: 'think' | 'act' | 'verify'; agentId: number; label: string; instruction?: string; enabled?: boolean }>; agents: Array<{ id: number; name: string }>; maxLoops: number }) => void): () => void;
    saveWorkflowEditor(state: { steps: Array<{ id: string; role: 'think' | 'act' | 'verify'; agentId: number; label: string; instruction?: string; enabled?: boolean }>; agents: Array<{ id: number; name: string }>; maxLoops: number }): Promise<{ ok: boolean }>;
    onWorkflowEditorInit(cb: (state: { steps: Array<{ id: string; role: 'think' | 'act' | 'verify'; agentId: number; label: string; instruction?: string; enabled?: boolean }>; agents: Array<{ id: number; name: string }>; maxLoops: number }) => void): () => void;
    openAgentEditor(state: { agent: { id: number; name: string; role: string; enabled: boolean; models: Record<'think' | 'act' | 'verify', RdModelBinding>; maxLoops?: number; maxRetries?: number; goal?: string; language?: 'ko' | 'en'; targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source'; systemPrompt?: string; safetyPolicy?: string }; profiles: RdModelBinding[]; defaultMaxLoops: number }): Promise<{ ok: boolean }>;
    saveAgentEditor(state: { agent: { id: number; name: string; role: string; enabled: boolean; models: Record<'think' | 'act' | 'verify', RdModelBinding>; maxLoops?: number; maxRetries?: number; goal?: string; language?: 'ko' | 'en'; targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source'; systemPrompt?: string; safetyPolicy?: string }; profiles: RdModelBinding[]; defaultMaxLoops: number }): Promise<{ ok: boolean }>;
    onAgentEditorInit(cb: (state: { agent: { id: number; name: string; role: string; enabled: boolean; models: Record<'think' | 'act' | 'verify', RdModelBinding>; maxLoops?: number; maxRetries?: number; goal?: string; language?: 'ko' | 'en'; targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source'; systemPrompt?: string; safetyPolicy?: string }; profiles: RdModelBinding[]; defaultMaxLoops: number }) => void): () => void;
    onAgentUpdated(cb: (state: { agent: { id: number; name: string; role: string; enabled: boolean; models: Record<'think' | 'act' | 'verify', RdModelBinding>; maxLoops?: number; maxRetries?: number; goal?: string; language?: 'ko' | 'en'; targetCategory?: 'web' | 'api' | 'android' | 'ios' | 'source'; systemPrompt?: string; safetyPolicy?: string }; profiles: RdModelBinding[]; defaultMaxLoops: number }) => void): () => void;
    onScanProgress(cb: (line: string) => void): () => void;
    onScanExecution(cb: (event: RdScanExecutionEvent) => void): () => void;
    onWorkflowProgress(cb: (event: RdWorkflowProgressEvent) => void): () => void;
    onScanDone(cb: (result: RdScanResult) => void): () => void;
    listRunSessions(): Promise<{ ok: boolean; sessions: Array<{ runId: string; status: 'running' | 'completed' | 'failed' | 'cancelled'; phase: string; target: string; scenarioId: string; reportDir: string; checkpointPath?: string; startedAt: string; updatedAt: string; findingCount?: number; verifiedFindingCount?: number; resumable: boolean }> }>;
    resumeRun(runId: string): Promise<{ started: boolean; runId?: string; error?: string }>;
    modelInfo(gguf: string): Promise<RdCliResult & { is_gguf?: boolean; size_bytes?: number; path?: string }>;
    pickGguf(): Promise<string | null>;
    openReportsDir(dir?: string): Promise<void>;
    hfSearch(q: string): Promise<{ ok: boolean; error?: string; models: RdHfModel[] }>;
    hfTree(repo: string): Promise<{ ok: boolean; error?: string; repo: string; entries: RdHfFileEntry[] }>;
    hfDownload(repo: string, file: string, sizeBytes?: number): Promise<{ ok: boolean; error?: string; path?: string; bytes?: number }>;
    hfDownloadCancel(repo: string, file: string): Promise<{ cancelled: boolean }>;
    onHfDownloadProgress(cb: (progress: RdHfDownloadProgress) => void): () => void;
    listLocalModels(): Promise<{ ok: boolean; models: { path: string; size: number; deletable: boolean }[] }>;
    deleteLocalModel(filePath: string): Promise<{ ok: boolean; error?: string }>;
    redAuthStart(): Promise<{ ok: boolean; userCode?: string; verificationUri?: string; error?: string }>;
    redAuthPoll(): Promise<{ ok: boolean; status: string; error?: string }>;
    redAuthStatus(): Promise<{ connected: boolean; username?: string; pending?: boolean; userCode?: string }>;
    redAuthLogout(): Promise<{ ok: boolean }>;
    redCatalog(q?: string): Promise<{ ok: boolean; items: RdRedItem[]; error?: string }>;
    redCatalogDetail(id: string): Promise<{ ok: boolean; detail?: { item: RdRedItem & { manifest: RdRedPackage }; comments: unknown[]; metrics: unknown }; error?: string }>;
    redInstall(id: string, version: number): Promise<{ ok: boolean; installed?: RdRedInstalled; error?: string; findings?: string[] }>;
    redInstalled(): Promise<{ ok: boolean; packages: RdRedInstalled[] }>;
    redDownloadModel(itemId: string): Promise<{ ok: boolean; error?: string; path?: string; bytes?: number }>;
    redPublish(pkg: RdRedPackage): Promise<{ ok: boolean; id?: string; version?: number; status?: string; findings?: string[]; error?: string }>;
    redTelemetry(enabled: boolean): Promise<{ ok: boolean; enabled: boolean }>;
    redTelemetryEnabled(): Promise<boolean>;
    redManagers(itemId: string): Promise<{ ok: boolean; managers: RdRedManager[]; error?: string }>;
    redAddManager(itemId: string, username: string): Promise<{ ok: boolean; manager?: RdRedManager; error?: string }>;
    redRemoveManager(itemId: string, userId: string): Promise<{ ok: boolean; error?: string }>;
    modelProfiles(): Promise<{ ok: boolean; profiles: RdModelBinding[]; error?: string }>;
    saveModelProfile(profile: RdModelBinding & { apiToken?: string }): Promise<{ ok: boolean; profile?: RdModelBinding; error?: string }>;
    deleteModelProfile(id: string): Promise<{ ok: boolean }>;
    saveAgentProfiles(agents: Array<{ id: number; name: string; role: string; enabled: boolean; models: Record<'think' | 'act' | 'verify', RdModelBinding> }>): Promise<{ ok: boolean }>;
    loadAgentProfiles(): Promise<{ ok: boolean; agents: Array<{ id: number; name: string; role: string; enabled: boolean; models: Record<'think' | 'act' | 'verify', RdModelBinding> }> }>;
    saveScenario(scenario: RdScenario): Promise<{ ok: boolean; error?: string }>;
}

interface Window {
    redDokebi: RdRedDokebiApi;
    __rd_errors: string[];
}
