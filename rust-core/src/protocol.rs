use crate::models::{AgentModels, ModelRef};
use anyhow::{anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionProfile {
    #[default]
    Observation,
    ControlledValidation,
    IntrusiveLab,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalMode {
    #[default]
    Ask,
    Bypass,
}

impl ExecutionProfile {
    pub fn from_text(value: &str) -> anyhow::Result<Self> {
        match value {
            "observation" => Ok(Self::Observation),
            "controlled-validation" => Ok(Self::ControlledValidation),
            "intrusive-lab" => Ok(Self::IntrusiveLab),
            _ => bail!("unknown execution profile: {value}"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    #[serde(default)]
    pub authorized: bool,
    #[serde(default, alias = "labAuthorized")]
    pub lab_authorized: bool,
    #[serde(default, alias = "isolatedLab")]
    pub isolated_lab: bool,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default = "safe_capabilities")]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesOfEngagement {
    #[serde(default, alias = "avoidUrls")]
    pub avoid_urls: Vec<String>,
    #[serde(default, alias = "avoidPaths")]
    pub avoid_paths: Vec<String>,
    #[serde(default, alias = "focusUrls")]
    pub focus_urls: Vec<String>,
    #[serde(default, alias = "focusPaths")]
    pub focus_paths: Vec<String>,
    #[serde(default = "default_rate_limit", alias = "rateLimitPerSecond")]
    pub rate_limit_per_second: u32,
    #[serde(default = "default_max_requests", alias = "maxRequests")]
    pub max_requests: u32,
    #[serde(default = "default_max_attempts", alias = "maxAttempts")]
    pub max_attempts: u32,
    #[serde(default, alias = "dryRun")]
    pub dry_run: bool,
}

impl Default for RulesOfEngagement {
    fn default() -> Self {
        Self {
            avoid_urls: Vec::new(),
            avoid_paths: Vec::new(),
            focus_urls: Vec::new(),
            focus_paths: Vec::new(),
            rate_limit_per_second: default_rate_limit(),
            max_requests: default_max_requests(),
            max_attempts: default_max_attempts(),
            dry_run: false,
        }
    }
}

fn default_rate_limit() -> u32 {
    10
}
fn default_max_requests() -> u32 {
    64
}
fn default_max_attempts() -> u32 {
    80
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationProfile {
    pub name: String,
    #[serde(default)]
    pub targets: Vec<String>,
    pub authorization: Authorization,
    #[serde(default, alias = "rulesOfEngagement")]
    pub rules_of_engagement: Option<RulesOfEngagement>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationProfiles {
    #[serde(default)]
    pub profiles: Vec<AuthorizationProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PocRequest {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(alias = "expectedStatus")]
    pub expected_status: u16,
    #[serde(default, alias = "expectedBodyContains")]
    pub expected_body_contains: Option<String>,
    #[serde(default, alias = "cleanupMethod")]
    pub cleanup_method: Option<String>,
    #[serde(default, alias = "cleanupPath")]
    pub cleanup_path: Option<String>,
}

fn safe_capabilities() -> Vec<String> {
    vec!["safe-http-probe".to_string()]
}

fn default_target_category() -> String {
    "web".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRuntimeConfig {
    #[serde(default = "default_max_tool_calls", alias = "maxToolCalls")]
    pub max_tool_calls: u32,
    #[serde(default = "default_max_calls_per_tool", alias = "maxCallsPerTool")]
    pub max_calls_per_tool: u32,
    #[serde(default = "default_tool_timeout", alias = "toolTimeoutSeconds")]
    pub tool_timeout_seconds: u64,
    #[serde(default = "default_http_bytes", alias = "httpMaxBytes")]
    pub http_max_bytes: usize,
    #[serde(default = "default_file_bytes", alias = "fileMaxBytes")]
    pub file_max_bytes: usize,
    #[serde(default, alias = "checkpointDir")]
    pub checkpoint_dir: Option<String>,
    #[serde(default, alias = "resumeFrom")]
    pub resume_from: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserToolRequest {
    pub action: String,
    pub url: String,
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub authorization: Authorization,
    #[serde(default, alias = "profile", alias = "executionProfile")]
    pub execution_profile: ExecutionProfile,
    #[serde(default, alias = "dryRun")]
    pub dry_run: bool,
    #[serde(default, alias = "timeoutMs")]
    pub timeout_ms: Option<u64>,
    #[serde(default, alias = "requestLogLimit")]
    pub request_log_limit: Option<usize>,
    #[serde(default, alias = "screenshotName")]
    pub screenshot_name: Option<String>,
}

impl Default for ToolRuntimeConfig {
    fn default() -> Self {
        Self {
            max_tool_calls: default_max_tool_calls(),
            max_calls_per_tool: default_max_calls_per_tool(),
            tool_timeout_seconds: default_tool_timeout(),
            http_max_bytes: default_http_bytes(),
            file_max_bytes: default_file_bytes(),
            checkpoint_dir: None,
            resume_from: None,
        }
    }
}

fn default_max_tool_calls() -> u32 {
    12
}
fn default_max_calls_per_tool() -> u32 {
    4
}
fn default_tool_timeout() -> u64 {
    15
}
fn default_http_bytes() -> usize {
    64 * 1024
}
fn default_file_bytes() -> usize {
    256 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WorkerRequest {
    Scenarios {
        #[serde(default)]
        id: Option<String>,
        #[serde(default, alias = "scenariosFile")]
        scenarios_file: Option<String>,
    },
    Check {
        #[serde(default)]
        id: Option<String>,
        target: String,
        #[serde(default)]
        authorization: Authorization,
        #[serde(default, alias = "profile", alias = "executionProfile")]
        execution_profile: ExecutionProfile,
    },
    Scan {
        #[serde(default)]
        id: Option<String>,
        target: String,
        #[serde(default = "default_target_category", alias = "targetCategory")]
        target_category: String,
        #[serde(default)]
        authorization: Authorization,
        #[serde(default, alias = "profile", alias = "executionProfile")]
        execution_profile: ExecutionProfile,
        #[serde(default, alias = "scenarioId")]
        scenario_id: Option<String>,
        #[serde(default, alias = "scenariosFile")]
        scenarios_file: Option<String>,
        #[serde(default)]
        models: Option<AgentModels>,
        #[serde(default)]
        agents: Option<Value>,
        #[serde(default, alias = "labAuthorized")]
        lab_authorized: Option<bool>,
        #[serde(default, alias = "isolatedLab")]
        isolated_lab: Option<bool>,
        #[serde(default)]
        capabilities: Option<Vec<String>>,
        #[serde(default)]
        poc: Option<PocRequest>,
        #[serde(default)]
        context: Option<String>,
        #[serde(default, alias = "maxTokens")]
        max_tokens: Option<u32>,
        #[serde(default, alias = "maxLoops")]
        max_loops: Option<u32>,
        #[serde(default, alias = "approvalMode")]
        approval_mode: ApprovalMode,
        #[serde(default, alias = "entryMode")]
        entry_mode: Option<String>,
        #[serde(default)]
        goal: Option<String>,
        #[serde(default)]
        language: Option<String>,
        #[serde(default, alias = "reportDir")]
        report_dir: Option<String>,
        #[serde(default, alias = "runId")]
        run_id: Option<String>,
        #[serde(default, alias = "checkpointDir")]
        checkpoint_dir: Option<String>,
        #[serde(default, alias = "resumeFrom")]
        resume_from: Option<String>,
        #[serde(default, alias = "toolRuntime")]
        runtime: Option<ToolRuntimeConfig>,
        #[serde(default, alias = "rulesOfEngagement")]
        rules_of_engagement: Option<RulesOfEngagement>,
        #[serde(default, alias = "authorizationProfilesFile")]
        authorization_profiles_file: Option<String>,
        #[serde(default, alias = "mcpConfigFile")]
        mcp_config_file: Option<String>,
        #[serde(default, alias = "outputFormat")]
        output_format: Option<String>,
        #[serde(default, alias = "failOnSeverity")]
        fail_on_severity: Option<String>,
        #[serde(default, alias = "failOnConfidence")]
        fail_on_confidence: Option<String>,
        #[serde(default, alias = "failOnStage")]
        fail_on_stage: Option<String>,
    },
    History {
        #[serde(default)]
        id: Option<String>,
        #[serde(default, alias = "checkpointDir")]
        checkpoint_dir: Option<String>,
        #[serde(default, alias = "runId")]
        run_id: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
        #[serde(default, alias = "resumableOnly")]
        resumable_only: bool,
    },
    ModelInfo {
        #[serde(default)]
        id: Option<String>,
        reference: String,
        #[serde(default = "default_revision")]
        revision: String,
        #[serde(default)]
        download: bool,
        #[serde(default, alias = "downloadDir")]
        download_dir: Option<String>,
        #[serde(default, alias = "tokenEnv")]
        token_env: Option<String>,
        #[serde(default)]
        token: Option<String>,
    },
    Browser {
        #[serde(default)]
        id: Option<String>,
        #[serde(flatten)]
        request: BrowserToolRequest,
    },
}

fn default_revision() -> String {
    "main".to_string()
}

fn parse_poc_json(raw: &str) -> anyhow::Result<PocRequest> {
    if raw.trim().is_empty() {
        bail!("RED_DOKEBI_POC_JSON is present but empty");
    }
    serde_json::from_str(raw).map_err(|error| anyhow!("RED_DOKEBI_POC_JSON is invalid: {error}"))
}

impl WorkerRequest {
    pub fn with_poc_from_env(mut self) -> anyhow::Result<Self> {
        let Self::Scan { poc, .. } = &mut self else {
            return Ok(self);
        };
        if poc.is_some() {
            return Ok(self);
        }
        let env_poc = match std::env::var("RED_DOKEBI_POC_JSON") {
            Ok(raw) => Some(parse_poc_json(&raw)?),
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => bail!("cannot read RED_DOKEBI_POC_JSON: {error}"),
        };
        *poc = env_poc;
        Ok(self)
    }

    pub fn from_argv(args: &[String]) -> anyhow::Result<Self> {
        if args.is_empty() || matches!(args[0].as_str(), "help" | "--help" | "-h") {
            return Ok(Self::Scenarios {
                id: None,
                scenarios_file: None,
            });
        }

        let mut values = HashMap::new();
        let mut i = 1;
        while i < args.len() {
            let key = args[i].trim_start_matches('-').to_string();
            if key.is_empty() {
                bail!("invalid argument {}", args[i]);
            }
            let value = args
                .get(i + 1)
                .ok_or_else(|| anyhow!("missing value for --{key}"))?
                .clone();
            values.insert(key, value);
            i += 2;
        }
        let auth = |m: &HashMap<String, String>| Authorization {
            authorized: flag(m, "authorized"),
            lab_authorized: flag(m, "lab-authorized"),
            isolated_lab: flag(m, "isolated-lab"),
            scope: split_scope(m.get("scope").map(String::as_str).unwrap_or("")),
            capabilities: m
                .get("capabilities")
                .map(|v| {
                    v.split(',')
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_else(safe_capabilities),
        };
        let profile = values
            .get("profile")
            .or_else(|| values.get("execution-profile"))
            .map(|v| ExecutionProfile::from_text(v))
            .transpose()?
            .unwrap_or_default();
        match args[0].as_str() {
            "scenarios" | "list-scenarios" => Ok(Self::Scenarios {
                id: values.get("id").cloned(),
                scenarios_file: values
                    .get("scenarios-file")
                    .or_else(|| values.get("scenario-file"))
                    .cloned(),
            }),
            "check" | "preflight" => Ok(Self::Check {
                id: values.get("id").cloned(),
                target: required(&values, "target")?,
                authorization: auth(&values),
                execution_profile: profile,
            }),
            "scan" => {
                let models = models_from_argv(&values)?;
                Ok(Self::Scan {
                    id: values.get("id").cloned(),
                    target: required(&values, "target")?,
                    target_category: values
                        .get("target-category")
                        .cloned()
                        .unwrap_or_else(|| "web".to_string()),
                    authorization: auth(&values),
                    execution_profile: profile,
                    scenario_id: values
                        .get("scenario-id")
                        .or_else(|| values.get("scenario"))
                        .cloned(),
                    scenarios_file: values
                        .get("scenarios-file")
                        .or_else(|| values.get("scenario-file"))
                        .cloned(),
                    models,
                    agents: None,
                    lab_authorized: if flag(&values, "lab-authorized") {
                        Some(true)
                    } else {
                        None
                    },
                    isolated_lab: if flag(&values, "isolated-lab") {
                        Some(true)
                    } else {
                        None
                    },
                    capabilities: values.get("capabilities").map(|value| {
                        value
                            .split(',')
                            .map(str::trim)
                            .filter(|item| !item.is_empty())
                            .map(str::to_string)
                            .collect()
                    }),
                    poc: None,
                    context: values.get("context").cloned(),
                    max_tokens: values.get("max-tokens").map(|v| v.parse()).transpose()?,
                    max_loops: values
                        .get("max-loops")
                        .map(|v| v.parse::<u32>())
                        .transpose()?
                        .map(|v| v.clamp(1, 8)),
                    approval_mode: match values.get("approval-mode").map(String::as_str) {
                        Some("bypass") => ApprovalMode::Bypass,
                        Some("ask") | None => ApprovalMode::Ask,
                        Some(other) => {
                            anyhow::bail!("approval-mode must be ask or bypass (got {other})")
                        }
                    },
                    entry_mode: values.get("entry-mode").cloned(),
                    goal: values.get("goal").cloned(),
                    language: values.get("language").cloned(),
                    report_dir: values.get("report-dir").cloned(),
                    run_id: values.get("run-id").cloned(),
                    checkpoint_dir: values.get("checkpoint-dir").cloned(),
                    resume_from: values.get("resume-from").cloned(),
                    runtime: None,
                    rules_of_engagement: None,
                    authorization_profiles_file: values.get("authorization-profiles-file").cloned(),
                    mcp_config_file: values.get("mcp-config-file").cloned(),
                    output_format: values
                        .get("output-format")
                        .or_else(|| values.get("format"))
                        .cloned(),
                    fail_on_severity: values
                        .get("fail-on-severity")
                        .or_else(|| values.get("min-severity"))
                        .cloned(),
                    fail_on_confidence: values
                        .get("fail-on-confidence")
                        .or_else(|| values.get("min-confidence"))
                        .cloned(),
                    fail_on_stage: values
                        .get("fail-on-stage")
                        .or_else(|| values.get("stage"))
                        .cloned(),
                })
            }
            "history" | "runs" | "checkpoints" | "list-checkpoints" => Ok(Self::History {
                id: values.get("id").cloned(),
                checkpoint_dir: values
                    .get("checkpoint-dir")
                    .or_else(|| values.get("dir"))
                    .cloned(),
                run_id: values.get("run-id").cloned(),
                limit: values.get("limit").map(|value| value.parse()).transpose()?,
                resumable_only: flag(&values, "resumable-only"),
            }),
            "model-info" | "model_info" => Ok(Self::ModelInfo {
                id: values.get("id").cloned(),
                reference: values
                    .get("reference")
                    .or_else(|| values.get("model"))
                    .or_else(|| values.get("gguf"))
                    .cloned()
                    .ok_or_else(|| anyhow!("missing model reference"))?,
                revision: values
                    .get("revision")
                    .cloned()
                    .unwrap_or_else(default_revision),
                download: flag(&values, "download"),
                download_dir: values.get("download-dir").cloned(),
                token_env: values
                    .get("token-env")
                    .or_else(|| values.get("hf-token-env"))
                    .cloned(),
                token: values
                    .get("token")
                    .or_else(|| values.get("hf-token"))
                    .cloned(),
            }),
            other => bail!("unknown command: {other}"),
        }
    }
}

fn required(values: &HashMap<String, String>, key: &str) -> anyhow::Result<String> {
    values
        .get(key)
        .cloned()
        .ok_or_else(|| anyhow!("missing --{key}"))
}

fn flag(values: &HashMap<String, String>, key: &str) -> bool {
    values
        .get(key)
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "on"))
        .unwrap_or(false)
}

fn split_scope(raw: &str) -> Vec<String> {
    raw.split([',', '\n'])
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .collect()
}

fn models_from_argv(values: &HashMap<String, String>) -> anyhow::Result<Option<AgentModels>> {
    let base = values
        .get("base-url")
        .or_else(|| values.get("provider-url"))
        .cloned();
    let model = values.get("model").cloned();
    if base.is_none() && model.is_none() {
        return Ok(None);
    }
    let provider = crate::models::ProviderConfig {
        provider: "openai-compatible".to_string(),
        gguf_path: None,
        base_url: base.ok_or_else(|| anyhow!("--base-url is required with --model"))?,
        model: model.ok_or_else(|| anyhow!("--model is required with --base-url"))?,
        token: None,
        token_env: values
            .get("token-env")
            .or_else(|| values.get("api-token-env"))
            .cloned(),
        timeout_seconds: values
            .get("timeout-seconds")
            .map(|v| v.parse())
            .transpose()?
            .unwrap_or(30),
        max_context_tokens: values
            .get("max-context-tokens")
            .map(|v| v.parse())
            .transpose()?,
        fallbacks: vec![],
    };
    Ok(Some(AgentModels::same(provider)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(flatten)]
    pub data: Map<String, Value>,
}

impl WorkerResponse {
    pub fn success(id: Option<String>) -> Self {
        Self {
            ok: true,
            id,
            kind: None,
            error: None,
            data: Map::new(),
        }
    }

    pub fn failure(id: Option<String>, kind: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            id,
            kind: Some(kind.into()),
            error: Some(crate::safety::redact(&error.into())),
            data: Map::new(),
        }
    }

    pub fn field(mut self, key: impl Into<String>, value: impl Serialize) -> Self {
        self.data.insert(
            key.into(),
            serde_json::to_value(value).unwrap_or(Value::Null),
        );
        self
    }

    pub fn exit_code(&self) -> i32 {
        if !self.ok {
            return 2;
        }
        self.data
            .get("exit_code")
            .and_then(Value::as_i64)
            .unwrap_or(0) as i32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInfoRequest {
    pub reference: ModelRef,
    #[serde(default)]
    pub download: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ci_output_gates_and_history_commands() {
        let request = WorkerRequest::from_argv(
            &[
                "scan",
                "--target",
                "https://example.test",
                "--authorized",
                "true",
                "--scope",
                "example.test",
                "--output-format",
                "sarif",
                "--fail-on-stage",
                "verified",
                "--fail-on-severity",
                "high",
                "--fail-on-confidence",
                "medium",
            ]
            .map(str::to_string),
        )
        .unwrap();
        match request {
            WorkerRequest::Scan {
                output_format,
                fail_on_stage,
                fail_on_severity,
                fail_on_confidence,
                ..
            } => {
                assert_eq!(output_format.as_deref(), Some("sarif"));
                assert_eq!(fail_on_stage.as_deref(), Some("verified"));
                assert_eq!(fail_on_severity.as_deref(), Some("high"));
                assert_eq!(fail_on_confidence.as_deref(), Some("medium"));
            }
            other => panic!("expected scan request, got {other:?}"),
        }

        let history = WorkerRequest::from_argv(
            &["history", "--checkpoint-dir", "reports", "--limit", "10"].map(str::to_string),
        )
        .unwrap();
        assert!(matches!(
            history,
            WorkerRequest::History {
                limit: Some(10),
                ..
            }
        ));
    }

    #[test]
    fn response_exit_code_distinguishes_protocol_and_gate_failures() {
        assert_eq!(
            WorkerResponse::failure(None, "protocol", "bad").exit_code(),
            2
        );
        assert_eq!(
            WorkerResponse::success(None)
                .field("exit_code", 1)
                .exit_code(),
            1
        );
    }

    #[test]
    fn scan_accepts_electron_request_field_names() {
        let request: WorkerRequest = serde_json::from_str(
            r#"{"command":"scan","target":"https://example.test","executionProfile":"intrusive-lab","labAuthorized":true,"isolatedLab":true,"capabilities":["safe-http-probe","intrusive-lab"],"agents":{"think":{"kind":"local-gguf","gguf_path":"model.gguf"}},"maxLoops":4,"goal":"prove state change","language":"en","poc":{"method":"POST","path":"/proof","body":"x","expected_status":201,"cleanup_method":"DELETE","cleanup_path":"/proof"}}"#,
        )
        .unwrap();
        match request {
            WorkerRequest::Scan {
                execution_profile,
                lab_authorized,
                isolated_lab,
                capabilities,
                agents,
                poc,
                max_loops,
                goal,
                language,
                run_id: None,
                checkpoint_dir: None,
                resume_from: None,
                ..
            } => {
                assert_eq!(execution_profile, ExecutionProfile::IntrusiveLab);
                assert_eq!(lab_authorized, Some(true));
                assert_eq!(isolated_lab, Some(true));
                assert_eq!(
                    capabilities.unwrap(),
                    vec!["safe-http-probe", "intrusive-lab"]
                );
                assert!(agents.is_some());
                assert_eq!(poc.unwrap().method, "POST");
                assert_eq!(max_loops, Some(4));
                assert_eq!(goal.as_deref(), Some("prove state change"));
                assert_eq!(language.as_deref(), Some("en"));
            }
            _ => panic!("expected scan request"),
        }
    }

    #[test]
    fn parses_camel_case_poc_environment_shape() {
        let poc = parse_poc_json(
            r#"{"method":"POST","path":"/proof","headers":{"content-type":"application/json"},"body":"{}","expectedStatus":201,"expectedBodyContains":"created","cleanupMethod":"DELETE","cleanupPath":"/proof"}"#,
        )
        .unwrap();
        assert_eq!(poc.method, "POST");
        assert_eq!(poc.expected_status, 201);
        assert_eq!(poc.expected_body_contains.as_deref(), Some("created"));
        assert_eq!(poc.cleanup_method.as_deref(), Some("DELETE"));
        assert_eq!(poc.cleanup_path.as_deref(), Some("/proof"));
        assert!(parse_poc_json("{not-json").is_err());
    }

    #[test]
    fn parses_browser_worker_protocol() {
        let request: WorkerRequest = serde_json::from_str(
            r##"{"id":"browser-1","command":"browser","action":"fill","url":"https://example.test/login","selector":"#password","value":"hidden","dryRun":true,"executionProfile":"controlled-validation","authorization":{"authorized":true,"lab_authorized":true,"scope":["example.test"],"capabilities":["browser-interact"]}}"##,
        )
        .unwrap();
        match request {
            WorkerRequest::Browser { id, request } => {
                assert_eq!(id.as_deref(), Some("browser-1"));
                assert_eq!(request.action, "fill");
                assert!(request.dry_run);
                assert_eq!(
                    request.execution_profile,
                    ExecutionProfile::ControlledValidation
                );
            }
            _ => panic!("expected browser request"),
        }
    }
}
