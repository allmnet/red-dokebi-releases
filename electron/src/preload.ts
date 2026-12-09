// Secure preload: expose a minimal, typed API. No node access in the renderer.
import { contextBridge, ipcRenderer } from 'electron';
import type { RedDokebiApi, ScanResult } from './shared';

const api: RedDokebiApi = {
    cliInfo: () => ipcRenderer.invoke('rd:cli-info'),
    appUpdateStatus: () => ipcRenderer.invoke('rd:app-update-status'),
    openAppUpdate: (url) => ipcRenderer.invoke('rd:app-update-open', url),
    scenarios: () => ipcRenderer.invoke('rd:scenarios'),
    checkSafety: (req) => ipcRenderer.invoke('rd:check', req),
    scan: (req) => ipcRenderer.invoke('rd:scan', req),
    cancelScan: () => ipcRenderer.invoke('rd:scan:cancel'),
    respondToExecution: (id, approved) => ipcRenderer.invoke('rd:scan:execution-response', id, approved),
    openWorkflowEditor: (state) => ipcRenderer.invoke('rd:workflow:open', state),
    saveWorkflowEditor: (state) => ipcRenderer.invoke('rd:workflow:save', state),
    onWorkflowUpdated: (cb) => {
        const listener = (_e: unknown, state: unknown) => cb(state as never);
        ipcRenderer.on('rd:workflow:updated', listener);
        return () => ipcRenderer.removeListener('rd:workflow:updated', listener);
    },
    onWorkflowEditorInit: (cb) => {
        const listener = (_e: unknown, state: unknown) => cb(state as never);
        ipcRenderer.on('rd:workflow:init', listener);
        return () => ipcRenderer.removeListener('rd:workflow:init', listener);
    },
    openAgentEditor: (state) => ipcRenderer.invoke('rd:agent-editor:open', state),
    saveAgentEditor: (state) => ipcRenderer.invoke('rd:agent-editor:save', state),
    onAgentEditorInit: (cb) => {
        const listener = (_e: unknown, state: unknown) => cb(state as never);
        ipcRenderer.on('rd:agent-editor:init', listener);
        return () => ipcRenderer.removeListener('rd:agent-editor:init', listener);
    },
    onAgentUpdated: (cb) => {
        const listener = (_e: unknown, state: unknown) => cb(state as never);
        ipcRenderer.on('rd:agent-editor:updated', listener);
        return () => ipcRenderer.removeListener('rd:agent-editor:updated', listener);
    },
    listRunSessions: () => ipcRenderer.invoke('rd:runs:list'),
    resumeRun: (runId: string) => ipcRenderer.invoke('rd:runs:resume', runId),
    onScanProgress: (cb) => {
        const listener = (_e: unknown, line: string) => cb(line);
        ipcRenderer.on('rd:scan:progress', listener);
        return () => ipcRenderer.removeListener('rd:scan:progress', listener);
    },
    onScanExecution: (cb) => {
        const listener = (_e: unknown, event: unknown) => cb(event as never);
        ipcRenderer.on('rd:scan:execution', listener);
        return () => ipcRenderer.removeListener('rd:scan:execution', listener);
    },
    onWorkflowProgress: (cb) => {
        const listener = (_e: unknown, event: unknown) => cb(event as never);
        ipcRenderer.on('rd:workflow:progress', listener);
        return () => ipcRenderer.removeListener('rd:workflow:progress', listener);
    },
    onScanDone: (cb) => {
        const listener = (_e: unknown, result: ScanResult) => cb(result);
        ipcRenderer.on('rd:scan:done', listener);
        return () => ipcRenderer.removeListener('rd:scan:done', listener);
    },
    modelInfo: (gguf) => ipcRenderer.invoke('rd:model-info', gguf),
    pickGguf: () => ipcRenderer.invoke('rd:pick-gguf'),
    openReportsDir: (dir) => ipcRenderer.invoke('rd:open-reports', dir),
    hfSearch: (q) => ipcRenderer.invoke('rd:hf-search', q),
    hfTree: (repo) => ipcRenderer.invoke('rd:hf-tree', repo),
    hfDownload: (repo, file, sizeBytes) => ipcRenderer.invoke('rd:hf-download', repo, file, sizeBytes),
    hfDownloadCancel: (repo, file) => ipcRenderer.invoke('rd:hf-download-cancel', repo, file),
    onHfDownloadProgress: (cb) => {
        const listener = (_e: unknown, progress: unknown) => cb(progress as never);
        ipcRenderer.on('rd:hf-download:progress', listener);
        return () => ipcRenderer.removeListener('rd:hf-download:progress', listener);
    },
    listLocalModels: () => ipcRenderer.invoke('rd:list-local-models'),
    deleteLocalModel: (filePath) => ipcRenderer.invoke('rd:delete-local-model', filePath),
    redAuthStart: () => ipcRenderer.invoke('rd:red-auth-start'),
    redAuthPoll: () => ipcRenderer.invoke('rd:red-auth-poll'),
    redAuthStatus: () => ipcRenderer.invoke('rd:red-auth-status'),
    redAuthLogout: () => ipcRenderer.invoke('rd:red-auth-logout'),
    redCatalog: (q) => ipcRenderer.invoke('rd:red-catalog', q),
    redCatalogDetail: (id) => ipcRenderer.invoke('rd:red-catalog-detail', id),
    redInstall: (id, version) => ipcRenderer.invoke('rd:red-install', id, version),
    redInstalled: () => ipcRenderer.invoke('rd:red-installed'),
    redDownloadModel: (itemId) => ipcRenderer.invoke('rd:red-download-model', itemId),
    redPublish: (pkg) => ipcRenderer.invoke('rd:red-publish', pkg),
    redTelemetry: (enabled) => ipcRenderer.invoke('rd:red-telemetry', enabled),
    redTelemetryEnabled: () => ipcRenderer.invoke('rd:red-telemetry-enabled'),
    redManagers: (itemId) => ipcRenderer.invoke('rd:red-managers', itemId),
    redAddManager: (itemId, username) => ipcRenderer.invoke('rd:red-add-manager', itemId, username),
    redRemoveManager: (itemId, userId) => ipcRenderer.invoke('rd:red-remove-manager', itemId, userId),
    modelProfiles: () => ipcRenderer.invoke('rd:model-profiles'),
    saveModelProfile: (profile) => ipcRenderer.invoke('rd:model-profile-save', profile),
    deleteModelProfile: (id) => ipcRenderer.invoke('rd:model-profile-delete', id),
    saveAgentProfiles: (agents) => ipcRenderer.invoke('rd:agent-profiles-save', agents),
    loadAgentProfiles: () => ipcRenderer.invoke('rd:agent-profiles-load'),
    saveScenario: (scenario) => ipcRenderer.invoke('rd:scenario-save', scenario),
};

contextBridge.exposeInMainWorld('redDokebi', api);
