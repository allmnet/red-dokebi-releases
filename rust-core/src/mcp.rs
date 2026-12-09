use crate::safety::redact;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Stdio;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};
use url::Url;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    #[serde(default)]
    pub servers: Vec<McpServer>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    pub name: String,
    #[serde(rename = "transport")]
    pub transport: McpTransport,
    #[serde(default, alias = "allowedTools")]
    pub allowed_tools: Vec<McpTool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum McpTransport {
    Http {
        url: String,
        #[serde(default, alias = "bearerTokenEnv")]
        bearer_token_env: Option<String>,
        #[serde(default, alias = "headersFromEnv")]
        headers_from_env: HashMap<String, String>,
    },
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, alias = "environmentFromEnv")]
        environment_from_env: HashMap<String, String>,
    },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpTool {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "object_schema", alias = "inputSchema")]
    pub input_schema: Value,
}

fn object_schema() -> Value {
    json!({"type":"object"})
}

impl McpConfig {
    pub async fn load(path: Option<&str>) -> anyhow::Result<Option<Self>> {
        let Some(path) = path else {
            return Ok(None);
        };
        let path = std::path::Path::new(path);
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            anyhow::bail!("MCP config must be a local .json file");
        }
        let bytes = tokio::fs::read(path).await?;
        let config: Self = serde_json::from_slice(&bytes)?;
        config.validate()?;
        Ok(Some(config))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.servers.is_empty() {
            anyhow::bail!("MCP config contains no explicitly allowed servers");
        }
        let mut server_names = std::collections::HashSet::new();
        for server in &self.servers {
            validate_identifier(&server.name, "MCP server")?;
            if !server_names.insert(&server.name) {
                anyhow::bail!("duplicate MCP server name: {}", server.name);
            }
            if server.allowed_tools.is_empty() {
                anyhow::bail!(
                    "MCP server '{}' has no explicitly allowed tools",
                    server.name
                );
            }
            let mut tools = std::collections::HashSet::new();
            for tool in &server.allowed_tools {
                if tool.name.trim().is_empty() || tool.name.len() > 200 || !tools.insert(&tool.name)
                {
                    anyhow::bail!(
                        "MCP server '{}' has an invalid or duplicate tool allowlist entry",
                        server.name
                    );
                }
            }
            match &server.transport {
                McpTransport::Http {
                    url,
                    bearer_token_env,
                    headers_from_env,
                } => {
                    let parsed = Url::parse(url)?;
                    let local = parsed.host_str().is_some_and(|host| {
                        host == "localhost" || host == "127.0.0.1" || host == "::1"
                    });
                    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && local) {
                        anyhow::bail!("MCP HTTP transport must use HTTPS (or loopback HTTP)");
                    }
                    if parsed.username() != "" || parsed.password().is_some() {
                        anyhow::bail!("credentials embedded in MCP URLs are not allowed");
                    }
                    if bearer_token_env
                        .as_deref()
                        .is_none_or(|value| value.trim().is_empty())
                        && headers_from_env.is_empty()
                    {
                        anyhow::bail!(
                            "MCP HTTP server '{}' has no configured authentication environment variable",
                            server.name
                        );
                    }
                }
                McpTransport::Stdio { command, .. } => {
                    if command.trim().is_empty() || command.contains('\0') {
                        anyhow::bail!("MCP stdio command is invalid");
                    }
                }
            }
        }
        Ok(())
    }

    pub fn entries(&self) -> Vec<(&McpServer, &McpTool)> {
        self.servers
            .iter()
            .flat_map(|server| server.allowed_tools.iter().map(move |tool| (server, tool)))
            .collect()
    }

    pub async fn call(&self, qualified: &str, arguments: Value) -> anyhow::Result<Value> {
        let (server, tool) = self
            .entries()
            .into_iter()
            .find(|(server, tool)| qualify(&server.name, &tool.name) == qualified)
            .ok_or_else(|| anyhow::anyhow!("MCP tool is not explicitly allowlisted"))?;
        let request = json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"tools/call",
            "params":{"name":tool.name,"arguments":arguments}
        });
        let result = match &server.transport {
            McpTransport::Http {
                url,
                bearer_token_env,
                headers_from_env,
            } => call_http(url, bearer_token_env.as_deref(), headers_from_env, request).await?,
            McpTransport::Stdio {
                command,
                args,
                environment_from_env,
            } => call_stdio(command, args, environment_from_env, request).await?,
        };
        let serialized = serde_json::to_vec(&result)?;
        if serialized.len() > 256 * 1024 {
            anyhow::bail!("MCP response exceeds 256KB safety bound");
        }
        Ok(redact_json(result))
    }
}

pub fn qualify(server: &str, tool: &str) -> String {
    format!("mcp.{server}.{tool}")
}

fn validate_identifier(value: &str, label: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value.len() > 80
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        anyhow::bail!("{label} name must use ASCII letters, digits, '-' or '_'");
    }
    Ok(())
}

async fn call_http(
    url: &str,
    bearer_env: Option<&str>,
    headers_from_env: &HashMap<String, String>,
    body: Value,
) -> anyhow::Result<Value> {
    let mut request = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?
        .post(url)
        .json(&body);
    if let Some(name) = bearer_env {
        let token = std::env::var(name).map_err(|_| {
            anyhow::anyhow!("MCP authentication environment variable is unavailable")
        })?;
        request = request.bearer_auth(token);
    }
    for (header, env_name) in headers_from_env {
        let value = std::env::var(env_name).map_err(|_| {
            anyhow::anyhow!("MCP authentication environment variable is unavailable")
        })?;
        request = request.header(header, value);
    }
    let response = request.send().await?;
    if !response.status().is_success() {
        anyhow::bail!("MCP HTTP request failed with status {}", response.status());
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if bytes.len().saturating_add(chunk.len()) > 256 * 1024 {
            anyhow::bail!("MCP HTTP response exceeds 256KB safety bound");
        }
        bytes.extend_from_slice(&chunk);
    }
    parse_rpc(serde_json::from_slice(&bytes)?)
}

async fn call_stdio(
    command: &str,
    args: &[String],
    environment_from_env: &HashMap<String, String>,
    call: Value,
) -> anyhow::Result<Value> {
    let mut command_builder = Command::new(command);
    command_builder
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for (target, source) in environment_from_env {
        let value = std::env::var(source).map_err(|_| {
            anyhow::anyhow!("MCP environment authentication variable is unavailable")
        })?;
        command_builder.env(target, value);
    }
    let mut child = command_builder.spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("MCP stdio input unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("MCP stdio output unavailable"))?;
    let initialize = json!({
        "jsonrpc":"2.0","id":0,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"red-dokebi-core","version":crate::VERSION}}
    });
    write_line(&mut stdin, &initialize).await?;
    let mut lines = BufReader::new(stdout).lines();
    read_rpc_id(&mut lines, 0).await?;
    write_line(
        &mut stdin,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}),
    )
    .await?;
    write_line(&mut stdin, &call).await?;
    let result = read_rpc_id(&mut lines, 1).await?;
    drop(stdin);
    let _ = child.kill().await;
    Ok(result)
}

async fn write_line(stdin: &mut tokio::process::ChildStdin, value: &Value) -> anyhow::Result<()> {
    stdin
        .write_all(serde_json::to_vec(value)?.as_slice())
        .await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;
    Ok(())
}

async fn read_rpc_id(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    id: u64,
) -> anyhow::Result<Value> {
    let mut bytes = 0;
    while let Some(line) = lines.next_line().await? {
        bytes += line.len();
        if bytes > 256 * 1024 {
            anyhow::bail!("MCP stdio response exceeds 256KB safety bound");
        }
        let value: Value = serde_json::from_str(&line)?;
        if value.get("id").and_then(Value::as_u64) == Some(id) {
            return parse_rpc(value);
        }
    }
    anyhow::bail!("MCP stdio server closed before responding")
}

fn parse_rpc(value: Value) -> anyhow::Result<Value> {
    if let Some(error) = value.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("MCP tool failed");
        anyhow::bail!("{}", redact(message));
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("MCP response is missing result"))
}

fn redact_json(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact(&text)),
        Value::Array(values) => Value::Array(values.into_iter().map(redact_json).collect()),
        Value::Object(values) => Value::Object(
            values
                .into_iter()
                .map(|(key, value)| {
                    let lower = key.to_ascii_lowercase();
                    let value = if [
                        "authorization",
                        "cookie",
                        "token",
                        "secret",
                        "password",
                        "api_key",
                    ]
                    .iter()
                    .any(|marker| lower.contains(marker))
                    {
                        Value::String("[REDACTED]".into())
                    } else {
                        redact_json(value)
                    };
                    (key, value)
                })
                .collect(),
        ),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauthenticated_http_mcp_fails_closed() {
        let config: McpConfig = serde_json::from_value(json!({
            "servers":[{"name":"remote","transport":{"type":"http","url":"https://mcp.example.test"},"allowed_tools":[{"name":"search"}]}]
        })).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn only_explicit_tool_names_are_exposed() {
        let config: McpConfig = serde_json::from_value(json!({
            "servers":[{"name":"local","transport":{"type":"stdio","command":"mcp.exe"},"allowed_tools":[{"name":"read"}]}]
        })).unwrap();
        config.validate().unwrap();
        assert_eq!(config.entries().len(), 1);
        assert_eq!(
            qualify(config.entries()[0].0.name.as_str(), "read"),
            "mcp.local.read"
        );
    }
}
