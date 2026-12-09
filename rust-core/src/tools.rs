use crate::{
    browser,
    mcp::McpConfig,
    policy::RequestBudget,
    protocol::{
        Authorization, BrowserToolRequest, ExecutionProfile, RulesOfEngagement, ToolRuntimeConfig,
    },
    safety::{ScopeGuard, check_capabilities, redact},
    sandbox::ContainerSandbox,
};
use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    time::Duration,
};
use url::Url;

#[derive(Debug, Clone, Serialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub capabilities: Vec<String>,
    pub parameters: Value,
    pub controlled: bool,
    pub intrusive: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ToolCall {
    pub tool: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolResult {
    pub tool: String,
    pub ok: bool,
    pub value: Value,
}

pub struct ToolRegistry {
    target: String,
    authorization: Authorization,
    profile: ExecutionProfile,
    scope: Option<ScopeGuard>,
    config: ToolRuntimeConfig,
    calls: HashMap<String, u32>,
    definitions: Vec<ToolDefinition>,
    budget: RequestBudget,
    mcp: Option<McpConfig>,
}

impl ToolRegistry {
    pub fn new(
        target: &str,
        _target_category: &str,
        authorization: &Authorization,
        profile: ExecutionProfile,
        scope: Option<ScopeGuard>,
        config: ToolRuntimeConfig,
    ) -> anyhow::Result<Self> {
        let budget = RequestBudget::new(RulesOfEngagement::default())?;
        Self::with_policy(
            target,
            _target_category,
            authorization,
            profile,
            scope,
            config,
            budget,
            None,
        )
    }

    pub fn with_policy(
        target: &str,
        _target_category: &str,
        authorization: &Authorization,
        profile: ExecutionProfile,
        scope: Option<ScopeGuard>,
        mut config: ToolRuntimeConfig,
        budget: RequestBudget,
        mcp: Option<McpConfig>,
    ) -> anyhow::Result<Self> {
        config.max_tool_calls = config.max_tool_calls.clamp(1, 64);
        config.max_calls_per_tool = config.max_calls_per_tool.clamp(1, 16);
        config.tool_timeout_seconds = config.tool_timeout_seconds.clamp(1, 60);
        config.http_max_bytes = config.http_max_bytes.clamp(1, 1024 * 1024);
        config.file_max_bytes = config.file_max_bytes.clamp(1, 4 * 1024 * 1024);
        let definitions = vec![
            ToolDefinition {
                name: "http.get".into(),
                description: "Bounded in-scope HTTP GET; no redirects outside scope".into(),
                capabilities: vec!["safe-http-probe".into()],
                parameters: json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}),
                controlled: false,
                intrusive: false,
            },
            ToolDefinition {
                name: "browser.fetch".into(),
                description: "Bounded in-scope browser-style GET with page text and metadata".into(),
                capabilities: vec!["safe-http-probe".into()],
                parameters: json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}),
                controlled: false,
                intrusive: false,
            },
            ToolDefinition {
                name: "browser.navigate".into(),
                description: "Authenticated browser navigation in a persistent scoped Electron profile; set dry_run to plan only".into(),
                capabilities: vec!["browser-read".into()],
                parameters: json!({"type":"object","properties":{"url":{"type":"string"},"dry_run":{"type":"boolean"}},"required":["url"]}),
                controlled: false,
                intrusive: false,
            },
            ToolDefinition {
                name: "browser.click".into(),
                description: "Click one selector in an authorized scoped persistent browser session".into(),
                capabilities: vec!["browser-interact".into()],
                parameters: json!({"type":"object","properties":{"url":{"type":"string"},"selector":{"type":"string"},"dry_run":{"type":"boolean"}},"required":["url","selector"]}),
                controlled: true,
                intrusive: false,
            },
            ToolDefinition {
                name: "browser.fill".into(),
                description: "Fill one selector in an authorized scoped persistent browser session; values are never returned in logs".into(),
                capabilities: vec!["browser-interact".into()],
                parameters: json!({"type":"object","properties":{"url":{"type":"string"},"selector":{"type":"string"},"value":{"type":"string"},"dry_run":{"type":"boolean"}},"required":["url","selector","value"]}),
                controlled: true,
                intrusive: false,
            },
            ToolDefinition {
                name: "browser.screenshot".into(),
                description: "Capture an in-scope page in the persistent browser profile and return sanitized HAR-style request metadata".into(),
                capabilities: vec!["browser-read".into()],
                parameters: json!({"type":"object","properties":{"url":{"type":"string"},"screenshot_name":{"type":"string"},"dry_run":{"type":"boolean"}},"required":["url"]}),
                controlled: false,
                intrusive: false,
            },
            ToolDefinition {
                name: "file.read".into(),
                description: "Read one bounded file below an explicitly approved local scope".into(),
                capabilities: vec!["file-read".into()],
                parameters: json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}),
                controlled: false,
                intrusive: false,
            },
            ToolDefinition {
                name: "source.search".into(),
                description: "Search text below an approved source directory with bounded results".into(),
                capabilities: vec!["source-read".into()],
                parameters: json!({"type":"object","properties":{"query":{"type":"string"},"path":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":50}},"required":["query"]}),
                controlled: false,
                intrusive: false,
            },
            ToolDefinition {
                name: "sandbox.run".into(),
                description: "Run a direct argv command in an ephemeral network-disabled Docker/Podman container".into(),
                capabilities: vec!["intrusive-lab".into(), "sandbox-exec".into()],
                parameters: json!({"type":"object","properties":{"image":{"type":"string"},"command":{"type":"array","items":{"type":"string"}}},"required":["image","command"]}),
                controlled: false,
                intrusive: true,
            },
        ];
        let mut definitions = definitions;
        if let Some(config) = &mcp {
            for (server, tool) in config.entries() {
                definitions.push(ToolDefinition {
                    name: crate::mcp::qualify(&server.name, &tool.name),
                    description: tool.description.clone(),
                    capabilities: vec!["mcp-use".into()],
                    parameters: tool.input_schema.clone(),
                    controlled: false,
                    intrusive: false,
                });
            }
        }
        Ok(Self {
            target: target.to_string(),
            authorization: authorization.clone(),
            profile,
            scope,
            config,
            calls: HashMap::new(),
            definitions,
            budget,
            mcp,
        })
    }

    pub fn definitions(&self) -> &[ToolDefinition] {
        &self.definitions
    }

    pub fn available_definitions(&self) -> Vec<&ToolDefinition> {
        let granted = self
            .authorization
            .capabilities
            .iter()
            .map(|item| item.to_ascii_lowercase())
            .collect::<HashSet<_>>();
        self.definitions
            .iter()
            .filter(|tool| {
                tool.capabilities
                    .iter()
                    .all(|capability| granted.contains(capability.as_str()))
                    && (!tool.controlled
                        || (self.profile != ExecutionProfile::Observation
                            && self.authorization.lab_authorized))
                    && (!tool.intrusive
                        || (self.profile == ExecutionProfile::IntrusiveLab
                            && self.authorization.isolated_lab
                            && self.authorization.lab_authorized))
            })
            .collect()
    }

    pub fn approval_risk(&self, call: &ToolCall) -> Option<&'static str> {
        if call.arguments.get("dry_run").and_then(Value::as_bool) == Some(true) {
            return None;
        }
        let definition = self
            .definitions
            .iter()
            .find(|definition| definition.name == call.tool)?;
        if definition.intrusive {
            Some("intrusive")
        } else if definition.controlled {
            Some("controlled")
        } else if call.tool.starts_with("mcp.") {
            Some("mcp")
        } else {
            None
        }
    }

    pub async fn invoke(&mut self, call: ToolCall) -> ToolResult {
        let result = self.invoke_inner(&call).await;
        match result {
            Ok(value) => ToolResult {
                tool: call.tool,
                ok: true,
                value,
            },
            Err(error) => ToolResult {
                tool: call.tool,
                ok: false,
                value: json!({"error": redact(&error.to_string())}),
            },
        }
    }

    async fn invoke_inner(&mut self, call: &ToolCall) -> anyhow::Result<Value> {
        let definition = self
            .definitions
            .iter()
            .find(|item| item.name == call.tool)
            .ok_or_else(|| anyhow::anyhow!("unknown tool: {}", call.tool))?
            .clone();
        self.check_limits(&call.tool)?;
        if definition.intrusive {
            if self.profile != ExecutionProfile::IntrusiveLab
                || !self.authorization.authorized
                || !self.authorization.lab_authorized
                || !self.authorization.isolated_lab
            {
                anyhow::bail!(
                    "intrusive tool blocked: explicit lab authorization and isolated-lab mode are required"
                );
            }
        }
        check_capabilities(
            &self.authorization,
            self.profile,
            &definition
                .capabilities
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>(),
        )?;
        let timeout_seconds = self.config.tool_timeout_seconds;
        let future = match call.tool.as_str() {
            "http.get" => self.http_get(call),
            "browser.fetch" => self.browser_fetch(call),
            "browser.navigate" => self.browser_action(call, "navigate"),
            "browser.click" => self.browser_action(call, "click"),
            "browser.fill" => self.browser_action(call, "fill"),
            "browser.screenshot" => self.browser_action(call, "screenshot"),
            "file.read" => self.file_read(call),
            "source.search" => self.source_search(call),
            "sandbox.run" => self.sandbox_run(call),
            _ => self.mcp_call(call),
        };
        tokio::time::timeout(Duration::from_secs(timeout_seconds), future)
            .await
            .map_err(|_| {
                anyhow::anyhow!("tool '{}' timed out after {timeout_seconds}s", call.tool)
            })?
    }

    fn check_limits(&mut self, name: &str) -> anyhow::Result<()> {
        let total: u32 = self.calls.values().sum();
        if total >= self.config.max_tool_calls {
            anyhow::bail!("run tool-call budget exhausted");
        }
        let current = self.calls.entry(name.to_string()).or_default();
        if *current >= self.config.max_calls_per_tool {
            anyhow::bail!("tool '{name}' rate budget exhausted");
        }
        *current += 1;
        Ok(())
    }

    fn http_client(&self) -> anyhow::Result<Client> {
        let _scope = self.scope.clone().ok_or_else(|| {
            anyhow::anyhow!("HTTP tools require a web/API target and explicit scope")
        })?;
        Ok(Client::builder()
            .timeout(Duration::from_secs(self.config.tool_timeout_seconds))
            .user_agent("red-dokebi-tool-runtime/0.1")
            .redirect(reqwest::redirect::Policy::none())
            .build()?)
    }

    fn argument_url(&self, arguments: &Value) -> anyhow::Result<Url> {
        let raw = arguments
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(&self.target);
        if raw.len() > 2_048 {
            anyhow::bail!("tool URL exceeds 2048 bytes");
        }
        let raw_url = if raw.starts_with('/') {
            self.scope
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("HTTP scope is unavailable"))?
                .check(&self.target)?
                .join(raw)?
                .to_string()
        } else {
            raw.to_string()
        };
        let parsed = self
            .scope
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("HTTP scope is unavailable"))?
            .check(&raw_url)?;
        Ok(parsed)
    }

    fn http_get<'a>(
        &'a self,
        call: &'a ToolCall,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Value>> + Send + 'a>>
    {
        Box::pin(async move {
            let url = self.argument_url(&call.arguments)?;
            let response = self.send_get(url, "http.get").await?;
            let Some(response) = response else {
                return Ok(json!({"dry_run": true, "tool": "http.get"}));
            };
            bounded_http_result(response, self.config.http_max_bytes, false).await
        })
    }

    fn browser_fetch<'a>(
        &'a self,
        call: &'a ToolCall,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Value>> + Send + 'a>>
    {
        Box::pin(async move {
            let url = self.argument_url(&call.arguments)?;
            let response = self.send_get(url, "browser.fetch").await?;
            let Some(response) = response else {
                return Ok(json!({"dry_run": true, "tool": "browser.fetch"}));
            };
            bounded_http_result(response, self.config.http_max_bytes, true).await
        })
    }

    fn browser_action<'a>(
        &'a self,
        call: &'a ToolCall,
        action: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Value>> + Send + 'a>>
    {
        Box::pin(async move {
            let request = BrowserToolRequest {
                action: action.into(),
                url: self.argument_url(&call.arguments)?.to_string(),
                selector: call
                    .arguments
                    .get("selector")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                value: call
                    .arguments
                    .get("value")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                authorization: self.authorization.clone(),
                execution_profile: self.profile,
                dry_run: call
                    .arguments
                    .get("dry_run")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                timeout_ms: Some(self.config.tool_timeout_seconds.saturating_mul(1_000)),
                request_log_limit: Some(100),
                screenshot_name: call
                    .arguments
                    .get("screenshot_name")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            browser::execute(None, &request).await
        })
    }

    async fn send_get(
        &self,
        mut url: Url,
        operation: &str,
    ) -> anyhow::Result<Option<reqwest::Response>> {
        for attempt in 0..4 {
            if !self.budget.acquire(operation, &url).await? {
                return Ok(None);
            }
            let response = self.http_client()?.get(url.clone()).send().await?;
            if !response.status().is_redirection() {
                return Ok(Some(response));
            }
            if attempt == 3 {
                anyhow::bail!("redirect limit exceeded");
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| anyhow::anyhow!("redirect response missing Location"))?;
            let next = url.join(location)?;
            url = self
                .scope
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("HTTP scope is unavailable"))?
                .check(next.as_str())?;
        }
        unreachable!()
    }

    fn mcp_call<'a>(
        &'a self,
        call: &'a ToolCall,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Value>> + Send + 'a>>
    {
        Box::pin(async move {
            let mcp = self
                .mcp
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("MCP tool registry is unavailable"))?;
            if !self.budget.acquire_operation(&call.tool).await? {
                return Ok(json!({"dry_run": true, "tool": call.tool}));
            }
            mcp.call(&call.tool, call.arguments.clone()).await
        })
    }

    fn approved_path(&self, raw: &str) -> anyhow::Result<PathBuf> {
        if raw.contains('\0') {
            anyhow::bail!("file path contains NUL");
        }
        let candidate = std::fs::canonicalize(raw)?;
        let scopes = self
            .authorization
            .scope
            .iter()
            .filter_map(|entry| std::fs::canonicalize(entry).ok())
            .collect::<Vec<_>>();
        if scopes.is_empty()
            || !scopes
                .iter()
                .any(|root| candidate == *root || candidate.starts_with(root))
        {
            anyhow::bail!("file path is outside approved local scope");
        }
        Ok(candidate)
    }

    fn file_read<'a>(
        &'a self,
        call: &'a ToolCall,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Value>> + Send + 'a>>
    {
        Box::pin(async move {
            let raw = call
                .arguments
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or(&self.target);
            let path = self.approved_path(raw)?;
            let metadata = tokio::fs::metadata(&path).await?;
            if !metadata.is_file() {
                anyhow::bail!("file.read requires a regular file");
            }
            if metadata.len() > self.config.file_max_bytes as u64 {
                anyhow::bail!("file exceeds configured read bound");
            }
            let bytes = tokio::fs::read(&path).await?;
            Ok(json!({
                "path": path,
                "size_bytes": bytes.len(),
                "text": redact(&String::from_utf8_lossy(&bytes))
            }))
        })
    }

    fn source_search<'a>(
        &'a self,
        call: &'a ToolCall,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Value>> + Send + 'a>>
    {
        Box::pin(async move {
            let query = call
                .arguments
                .get("query")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("source.search requires query"))?;
            if query.trim().is_empty() || query.len() > 512 {
                anyhow::bail!("source.search query must contain 1-512 bytes");
            }
            let root_raw = call
                .arguments
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or(&self.target);
            let root = self.approved_path(root_raw)?;
            let limit = call
                .arguments
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, 50) as usize;
            let mut files = Vec::new();
            collect_search_files(&root, &mut files, 2_000)?;
            let needle = query.to_ascii_lowercase();
            let mut matches = Vec::new();
            for path in files {
                let metadata = std::fs::metadata(&path)?;
                if metadata.len() > self.config.file_max_bytes as u64 {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                for (index, line) in text.lines().enumerate() {
                    if line.to_ascii_lowercase().contains(&needle) {
                        matches.push(json!({
                            "path": path.strip_prefix(&root).unwrap_or(&path),
                            "line": index + 1,
                            "text": redact(&line.chars().take(500).collect::<String>())
                        }));
                        if matches.len() >= limit {
                            return Ok(
                                json!({"query": query, "matches": matches, "truncated": true}),
                            );
                        }
                    }
                }
            }
            Ok(json!({"query": query, "matches": matches, "truncated": false}))
        })
    }

    fn sandbox_run<'a>(
        &'a self,
        call: &'a ToolCall,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Value>> + Send + 'a>>
    {
        Box::pin(async move {
            let image = call
                .arguments
                .get("image")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("sandbox.run requires image"))?;
            let command = call
                .arguments
                .get("command")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow::anyhow!("sandbox.run requires command argv"))?
                .iter()
                .map(|item| item.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| anyhow::anyhow!("sandbox command entries must be strings"))?;
            if command.len() > 16 || image.len() > 256 {
                anyhow::bail!("sandbox request exceeds argument bounds");
            }
            let sandbox = ContainerSandbox::detect().await?;
            let output = sandbox
                .run(image, &command, self.config.tool_timeout_seconds.min(30))
                .await?;
            Ok(serde_json::to_value(output)?)
        })
    }
}

async fn bounded_http_result(
    response: reqwest::Response,
    limit: usize,
    browser: bool,
) -> anyhow::Result<Value> {
    let final_url = response.url().to_string();
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let mut headers = Map::new();
    for (name, value) in response.headers() {
        if matches!(
            name.as_str(),
            "content-type"
                | "content-length"
                | "server"
                | "x-powered-by"
                | "content-security-policy"
                | "strict-transport-security"
        ) {
            headers.insert(
                name.to_string(),
                Value::String(redact(value.to_str().unwrap_or("[binary]"))),
            );
        }
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let remaining = limit.saturating_sub(bytes.len());
        if chunk.len() > remaining {
            bytes.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    let text = redact(&String::from_utf8_lossy(&bytes));
    let mut value = json!({
        "url": final_url,
        "status": status,
        "content_type": content_type,
        "headers": headers,
        "body": text,
        "truncated": truncated
    });
    if browser {
        value.as_object_mut().unwrap().insert(
            "title".into(),
            Value::String(extract_title(&text).unwrap_or_default()),
        );
    }
    Ok(value)
}

fn extract_title(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<title>")? + "<title>".len();
    let end = lower[start..].find("</title>")? + start;
    Some(text[start..end].trim().chars().take(300).collect())
}

fn collect_search_files(
    root: &Path,
    output: &mut Vec<PathBuf>,
    limit: usize,
) -> anyhow::Result<()> {
    if root.is_file() {
        output.push(root.to_path_buf());
        return Ok(());
    }
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if HashSet::from([
                ".git",
                "node_modules",
                "target",
                "build",
                ".next",
                "dist",
                "coverage",
            ])
            .contains(name.as_str())
            {
                continue;
            }
            collect_search_files(&entry.path(), output, limit)?;
        } else if file_type.is_file() {
            output.push(entry.path());
        }
        if output.len() >= limit {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(scope: String, capabilities: &[&str]) -> Authorization {
        Authorization {
            authorized: true,
            scope: vec![scope],
            capabilities: capabilities.iter().map(|value| value.to_string()).collect(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn unknown_tool_fails_without_side_effects() {
        let authorization = auth("example.test".into(), &["safe-http-probe"]);
        let scope = Some(ScopeGuard::new(&authorization.scope).unwrap());
        let mut registry = ToolRegistry::new(
            "https://example.test",
            "web",
            &authorization,
            ExecutionProfile::Observation,
            scope,
            ToolRuntimeConfig::default(),
        )
        .unwrap();
        let result = registry
            .invoke(ToolCall {
                tool: "shell".into(),
                arguments: json!({}),
            })
            .await;
        assert!(!result.ok);
        assert!(
            !registry
                .definitions()
                .iter()
                .any(|tool| tool.name == "shell")
        );
    }

    #[tokio::test]
    async fn sandbox_is_intrusive_and_fail_closed() {
        let authorization = auth(".".into(), &["safe-http-probe", "intrusive-lab"]);
        let mut registry = ToolRegistry::new(
            ".",
            "source",
            &authorization,
            ExecutionProfile::ControlledValidation,
            None,
            ToolRuntimeConfig::default(),
        )
        .unwrap();
        let result = registry
            .invoke(ToolCall {
                tool: "sandbox.run".into(),
                arguments: json!({"image":"busybox","command":["id"]}),
            })
            .await;
        assert!(!result.ok);
        assert!(result.value["error"].to_string().contains("blocked"));
    }

    #[tokio::test]
    async fn file_read_stays_bounded_to_explicit_scope() {
        let directory = tempfile::tempdir().unwrap();
        let inside = directory.path().join("source.txt");
        let outside = directory
            .path()
            .parent()
            .unwrap()
            .join(format!("outside-{}.txt", std::process::id()));
        std::fs::write(&inside, "safe source").unwrap();
        std::fs::write(&outside, "not approved").unwrap();
        let authorization = auth(directory.path().display().to_string(), &["file-read"]);
        let mut registry = ToolRegistry::new(
            directory.path().to_string_lossy().as_ref(),
            "source",
            &authorization,
            ExecutionProfile::Observation,
            None,
            ToolRuntimeConfig::default(),
        )
        .unwrap();
        let allowed = registry
            .invoke(ToolCall {
                tool: "file.read".into(),
                arguments: json!({"path": inside}),
            })
            .await;
        assert!(allowed.ok);
        let blocked = registry
            .invoke(ToolCall {
                tool: "file.read".into(),
                arguments: json!({"path": outside}),
            })
            .await;
        assert!(!blocked.ok);
        assert!(blocked.value["error"].to_string().contains("outside"));
        let _ = std::fs::remove_file(outside);
    }

    #[tokio::test]
    async fn per_tool_rate_budget_is_enforced() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("source.txt");
        std::fs::write(&file, "safe source").unwrap();
        let authorization = auth(directory.path().display().to_string(), &["file-read"]);
        let config = ToolRuntimeConfig {
            max_calls_per_tool: 1,
            ..Default::default()
        };
        let mut registry = ToolRegistry::new(
            directory.path().to_string_lossy().as_ref(),
            "source",
            &authorization,
            ExecutionProfile::Observation,
            None,
            config,
        )
        .unwrap();
        let call = || ToolCall {
            tool: "file.read".into(),
            arguments: json!({"path": file}),
        };
        assert!(registry.invoke(call()).await.ok);
        let second = registry.invoke(call()).await;
        assert!(!second.ok);
        assert!(second.value["error"].to_string().contains("rate budget"));
    }

    #[tokio::test]
    async fn mcp_tools_are_exposed_only_when_explicitly_allowed() {
        let authorization = auth(".".into(), &["mcp-use"]);
        let mcp: crate::mcp::McpConfig = serde_json::from_value(json!({
            "servers":[{
                "name":"local",
                "transport":{"type":"stdio","command":"mcp-test-server"},
                "allowed_tools":[{"name":"read","description":"Read approved data"}]
            }]
        }))
        .unwrap();
        let registry = ToolRegistry::with_policy(
            ".",
            "source",
            &authorization,
            ExecutionProfile::Observation,
            None,
            ToolRuntimeConfig::default(),
            RequestBudget::new(RulesOfEngagement::default()).unwrap(),
            Some(mcp),
        )
        .unwrap();
        assert!(
            registry
                .available_definitions()
                .iter()
                .any(|tool| tool.name == "mcp.local.read")
        );
        assert!(
            !registry
                .available_definitions()
                .iter()
                .any(|tool| tool.name == "mcp.local.write")
        );
    }

    #[tokio::test]
    async fn browser_tools_are_scoped_and_hide_fill_values_in_dry_run() {
        let authorization = auth("example.test".into(), &["browser-read", "browser-interact"]);
        let mut authorization = authorization;
        authorization.lab_authorized = true;
        let scope = Some(ScopeGuard::new(&authorization.scope).unwrap());
        let mut registry = ToolRegistry::new(
            "https://example.test/login",
            "web",
            &authorization,
            ExecutionProfile::ControlledValidation,
            scope,
            ToolRuntimeConfig::default(),
        )
        .unwrap();
        assert!(
            registry
                .available_definitions()
                .iter()
                .any(|tool| tool.name == "browser.fill")
        );
        let result = registry
            .invoke(ToolCall {
                tool: "browser.fill".into(),
                arguments: json!({
                    "url": "https://example.test/login",
                    "selector": "#password",
                    "value": "must-not-appear",
                    "dry_run": true
                }),
            })
            .await;
        assert!(result.ok);
        assert_eq!(result.value["dry_run"], true);
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("must-not-appear")
        );
    }

    #[test]
    fn browser_interaction_is_not_advertised_in_observation_mode() {
        let authorization = auth("example.test".into(), &["browser-interact"]);
        let registry = ToolRegistry::new(
            "https://example.test/",
            "web",
            &authorization,
            ExecutionProfile::Observation,
            Some(ScopeGuard::new(&authorization.scope).unwrap()),
            ToolRuntimeConfig::default(),
        )
        .unwrap();
        assert!(
            !registry
                .available_definitions()
                .iter()
                .any(|tool| tool.name == "browser.click")
        );
    }
}
