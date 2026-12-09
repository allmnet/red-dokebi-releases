use crate::{
    evidence::ReplayExchange,
    policy::RequestBudget,
    protocol::{Authorization, ExecutionProfile, PocRequest},
    safety::{ScopeGuard, check_capabilities, redact},
};
use futures_util::StreamExt;
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr, time::Duration};
use url::Url;

pub const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpEvidence {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub headers: serde_json::Value,
    pub body: String,
    pub body_truncated: bool,
    pub request_headers: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PocEvidence {
    pub before: HttpEvidence,
    pub proof: HttpEvidence,
    pub after: HttpEvidence,
    pub cleanup: Option<HttpEvidence>,
    pub cleanup_after: Option<HttpEvidence>,
    pub expected_status_matched: bool,
    pub expected_body_matched: bool,
}

impl PocEvidence {
    pub fn replay(&self) -> Vec<ReplayExchange> {
        let mut replay = Vec::new();
        let entries = [
            ("before", &self.before),
            ("proof", &self.proof),
            ("after", &self.after),
        ];
        for (index, (label, evidence)) in entries.into_iter().enumerate() {
            replay.push(exchange(index as u32 + 1, label, evidence));
        }
        if let Some(evidence) = &self.cleanup {
            replay.push(exchange(replay.len() as u32 + 1, "cleanup", evidence));
        }
        if let Some(evidence) = &self.cleanup_after {
            replay.push(exchange(replay.len() as u32 + 1, "cleanup-after", evidence));
        }
        replay
    }
}

fn exchange(step: u32, label: &str, evidence: &HttpEvidence) -> ReplayExchange {
    ReplayExchange {
        step,
        label: label.into(),
        request: serde_json::json!({
            "method": evidence.method,
            "url": evidence.url,
            "headers": evidence.request_headers,
            "body": evidence.request_body,
        }),
        response: serde_json::json!({
            "status": evidence.status,
            "headers": evidence.headers,
            "body": evidence.body,
            "body_truncated": evidence.body_truncated,
        }),
    }
}

pub async fn execute_poc(
    base_target: &str,
    authorization: &Authorization,
    profile: ExecutionProfile,
    scope: &ScopeGuard,
    poc: &PocRequest,
) -> anyhow::Result<PocEvidence> {
    execute_poc_impl(base_target, authorization, profile, scope, poc, None).await
}

pub async fn execute_poc_with_budget(
    base_target: &str,
    authorization: &Authorization,
    profile: ExecutionProfile,
    scope: &ScopeGuard,
    poc: &PocRequest,
    budget: &RequestBudget,
) -> anyhow::Result<PocEvidence> {
    execute_poc_impl(
        base_target,
        authorization,
        profile,
        scope,
        poc,
        Some(budget),
    )
    .await
}

async fn execute_poc_impl(
    base_target: &str,
    authorization: &Authorization,
    profile: ExecutionProfile,
    scope: &ScopeGuard,
    poc: &PocRequest,
    budget: Option<&RequestBudget>,
) -> anyhow::Result<PocEvidence> {
    if profile == ExecutionProfile::Observation {
        anyhow::bail!("lab_http_request is blocked outside the intrusive-lab execution profile");
    }
    if !authorization.authorized
        || !authorization.lab_authorized
        || (profile == ExecutionProfile::IntrusiveLab && !authorization.isolated_lab)
    {
        anyhow::bail!(
            "lab_http_request requires explicit authorization, lab authorization, and isolated-lab for intrusive execution"
        );
    }
    if profile == ExecutionProfile::IntrusiveLab {
        check_capabilities(authorization, profile, &["intrusive-lab".into()])?;
    }
    check_capabilities(authorization, profile, &["lab-http-request".into()])?;

    let method = parse_method(&poc.method)?;
    if profile == ExecutionProfile::ControlledValidation && matches!(method, Method::DELETE) {
        anyhow::bail!("controlled validation cannot use DELETE as the proof request");
    }
    let primary_url = proof_url(base_target, &poc.path, scope)?;
    validate_lab_host(&primary_url, authorization).await?;
    require_method_capability(authorization, profile, &method)?;
    require_method_capability(authorization, profile, &Method::GET)?;

    let body = poc.body.as_deref().unwrap_or("");
    if body.len() > MAX_HTTP_BODY_BYTES {
        anyhow::bail!("PoC request body exceeds the 64KB limit");
    }
    let request_headers = validate_headers(&poc.headers)?;
    if poc.cleanup_method.is_some() != poc.cleanup_path.is_some() {
        anyhow::bail!("cleanup_method and cleanup_path must be supplied together");
    }
    if profile == ExecutionProfile::ControlledValidation && poc.cleanup_method.is_none() {
        anyhow::bail!("controlled validation requires a cleanup method and path");
    }
    let (cleanup_method, cleanup_url) = match (&poc.cleanup_method, &poc.cleanup_path) {
        (Some(method), Some(path)) => {
            let method = parse_method(method)?;
            require_method_capability(authorization, profile, &method)?;
            let url = proof_url(base_target, path, scope)?;
            validate_lab_host(&url, authorization).await?;
            (Some(method), Some(url))
        }
        _ => (None, None),
    };

    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let before = bounded_request(
        &client,
        Method::GET,
        &primary_url,
        &[],
        "",
        budget,
        "poc.before",
    )
    .await?;
    let proof = bounded_request(
        &client,
        method,
        &primary_url,
        &request_headers,
        body,
        budget,
        "poc.proof",
    )
    .await?;
    let after = bounded_request(
        &client,
        Method::GET,
        &primary_url,
        &[],
        "",
        budget,
        "poc.after",
    )
    .await?;

    let expected_status_matched = proof.status == poc.expected_status;
    let expected_body_matched = poc
        .expected_body_contains
        .as_deref()
        .is_none_or(|expected| proof.body.contains(expected));

    let (cleanup, cleanup_after) = if let (Some(method), Some(url)) = (cleanup_method, cleanup_url)
    {
        let cleanup =
            bounded_request(&client, method, &url, &[], "", budget, "poc.cleanup").await?;
        let cleanup_after = bounded_request(
            &client,
            Method::GET,
            &url,
            &[],
            "",
            budget,
            "poc.cleanup-after",
        )
        .await?;
        (Some(cleanup), Some(cleanup_after))
    } else {
        (None, None)
    };

    Ok(PocEvidence {
        before,
        proof,
        after,
        cleanup,
        cleanup_after,
        expected_status_matched,
        expected_body_matched,
    })
}

fn parse_method(raw: &str) -> anyhow::Result<Method> {
    let method = Method::from_bytes(raw.trim().to_ascii_uppercase().as_bytes())?;
    if !matches!(
        method,
        Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        anyhow::bail!("lab HTTP method is not allowed: {method}");
    }
    Ok(method)
}

fn require_method_capability(
    authorization: &Authorization,
    profile: ExecutionProfile,
    method: &Method,
) -> anyhow::Result<()> {
    check_capabilities(
        authorization,
        profile,
        &[format!("lab-http:{}", method.as_str().to_ascii_lowercase())],
    )
}

fn proof_url(base: &str, path: &str, scope: &ScopeGuard) -> anyhow::Result<Url> {
    if !path.starts_with('/') || path.starts_with("//") || path.contains('\\') {
        anyhow::bail!("PoC path must be an absolute same-origin path");
    }
    let base = scope.check(base)?;
    let url = base.join(path)?;
    if url.host_str() != base.host_str()
        || url.port_or_known_default() != base.port_or_known_default()
    {
        anyhow::bail!("PoC path changed the origin");
    }
    scope.check(url.as_str())?;
    Ok(url)
}

async fn validate_lab_host(url: &Url, authorization: &Authorization) -> anyhow::Result<()> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("PoC target has no host"))?;
    let explicitly_in_scope = authorization.scope.iter().any(|entry| {
        let scope_host = if let Ok(parsed) = Url::parse(entry) {
            parsed.host_str().unwrap_or("").to_string()
        } else {
            entry.trim().trim_end_matches('.').to_string()
        };
        host == scope_host || host.ends_with(&format!(".{scope_host}"))
    });
    if !explicitly_in_scope {
        anyhow::bail!("PoC target is not explicitly included in the lab scope");
    }
    let explicit_url_scope = authorization.scope.iter().any(|entry| {
        Url::parse(entry)
            .ok()
            .and_then(|parsed| parsed.host_str().map(str::to_string))
            .is_some_and(|scope_host| host == scope_host)
    });
    if explicit_url_scope {
        return Ok(());
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return Ok(());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_lab_ip(ip) {
            return Ok(());
        }
    } else {
        let port = url.port_or_known_default().unwrap_or(80);
        let addresses = tokio::net::lookup_host((host, port)).await?;
        if addresses.map(|entry| entry.ip()).all(is_private_lab_ip) {
            return Ok(());
        }
    }
    anyhow::bail!(
        "PoC target must resolve to localhost/private-lab addresses unless an exact URL-to-host scope entry explicitly names it"
    )
}

fn is_private_lab_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(value) => {
            value.is_loopback()
                || value.is_private()
                || value.is_link_local()
                || (value.octets()[0] == 100 && (64..=127).contains(&value.octets()[1]))
        }
        IpAddr::V6(value) => {
            value.is_loopback() || value.is_unique_local() || value.is_unicast_link_local()
        }
    }
}

fn validate_headers(
    headers: &std::collections::HashMap<String, String>,
) -> anyhow::Result<Vec<(String, String)>> {
    let forbidden: HashSet<&str> = [
        "host",
        "content-length",
        "connection",
        "transfer-encoding",
        "proxy-authorization",
    ]
    .into_iter()
    .collect();
    let mut output = Vec::new();
    for (name, value) in headers {
        let normalized = name.trim().to_ascii_lowercase();
        if forbidden.contains(normalized.as_str()) {
            anyhow::bail!("PoC header is not allowed: {name}");
        }
        reqwest::header::HeaderName::from_bytes(name.as_bytes())?;
        reqwest::header::HeaderValue::from_str(value)?;
        output.push((name.clone(), value.clone()));
    }
    Ok(output)
}

async fn bounded_request(
    client: &Client,
    method: Method,
    url: &Url,
    headers: &[(String, String)],
    body: &str,
    budget: Option<&RequestBudget>,
    operation: &str,
) -> anyhow::Result<HttpEvidence> {
    let request_headers = headers
        .iter()
        .map(|(name, value)| (name.clone(), serde_json::Value::String(redact(value))))
        .collect::<serde_json::Map<_, _>>();
    let request_body = (!body.is_empty()).then(|| redact(body));
    if let Some(budget) = budget
        && !budget.acquire(operation, url).await?
    {
        return Ok(HttpEvidence {
            method: method.to_string(),
            url: url.to_string(),
            status: 0,
            headers: serde_json::json!({}),
            body: "[DRY RUN: no request sent]".into(),
            body_truncated: false,
            request_headers: serde_json::Value::Object(request_headers),
            request_body,
        });
    }
    let mut request = client.request(method.clone(), url.clone());
    for (name, value) in headers {
        request = request.header(name, value);
    }
    if !body.is_empty() {
        request = request.body(body.to_string());
    }
    let response = request.send().await?;
    let status = response.status().as_u16();
    if response.status().is_redirection() {
        anyhow::bail!("lab HTTP redirects are disabled; no redirect was followed");
    }
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                serde_json::Value::String(redact(value.to_str().unwrap_or("[binary]"))),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let remaining = MAX_HTTP_BODY_BYTES.saturating_sub(bytes.len());
        if chunk.len() > remaining {
            bytes.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(HttpEvidence {
        method: method.to_string(),
        url: url.to_string(),
        status,
        headers: serde_json::Value::Object(headers),
        body: redact(&String::from_utf8_lossy(&bytes)),
        body_truncated: truncated,
        request_headers: serde_json::Value::Object(request_headers),
        request_body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::preflight;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };

    async fn state_server() -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let active = Arc::new(Mutex::new(false));
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let active = active.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0; 4096];
                    loop {
                        let count = socket.read(&mut buffer).await.unwrap_or(0);
                        if count == 0 {
                            return;
                        }
                        request.extend_from_slice(&buffer[..count]);
                        if let Some(headers_end) = request.windows(4).position(|v| v == b"\r\n\r\n")
                        {
                            let header_text = String::from_utf8_lossy(&request[..headers_end]);
                            let content_length = header_text
                                .lines()
                                .find_map(|line| {
                                    line.strip_prefix("Content-Length: ")
                                        .and_then(|value| value.parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if request.len() >= headers_end + 4 + content_length {
                                break;
                            }
                        }
                    }
                    let text = String::from_utf8_lossy(&request);
                    let method = text.split_whitespace().next().unwrap_or("");
                    let (status, body) = match method {
                        "POST" => {
                            *active.lock().unwrap() = true;
                            ("201 Created", "changed=active")
                        }
                        "DELETE" => {
                            *active.lock().unwrap() = false;
                            ("200 OK", "changed=inactive")
                        }
                        _ => {
                            if *active.lock().unwrap() {
                                ("200 OK", "active")
                            } else {
                                ("200 OK", "inactive")
                            }
                        }
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        (format!("http://{address}"), task)
    }

    fn lab_authorization(host: &str) -> Authorization {
        Authorization {
            authorized: true,
            lab_authorized: true,
            isolated_lab: true,
            scope: vec![host.into()],
            capabilities: [
                "safe-http-probe",
                "intrusive-lab",
                "lab-http-request",
                "lab-http:get",
                "lab-http:post",
                "lab-http:delete",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        }
    }

    #[tokio::test]
    async fn post_changes_state_and_delete_cleans_up() {
        let (target, server) = state_server().await;
        let authorization = lab_authorization("127.0.0.1");
        let scope = preflight(&target, &authorization, ExecutionProfile::IntrusiveLab).unwrap();
        let poc = PocRequest {
            method: "POST".into(),
            path: "/state".into(),
            headers: [("content-type".into(), "text/plain".into())]
                .into_iter()
                .collect(),
            body: Some("activate".into()),
            expected_status: 201,
            expected_body_contains: Some("active".into()),
            cleanup_method: Some("DELETE".into()),
            cleanup_path: Some("/state".into()),
        };

        let evidence = execute_poc(
            &target,
            &authorization,
            ExecutionProfile::IntrusiveLab,
            &scope,
            &poc,
        )
        .await
        .unwrap();
        assert_eq!(evidence.before.body, "inactive");
        assert_eq!(evidence.proof.status, 201);
        assert_eq!(evidence.after.body, "active");
        assert!(evidence.expected_status_matched);
        assert!(evidence.expected_body_matched);
        assert_eq!(evidence.cleanup.as_ref().unwrap().method, "DELETE");
        assert_eq!(evidence.cleanup_after.as_ref().unwrap().body, "inactive");
        assert_eq!(evidence.replay().len(), 5);
        assert_eq!(evidence.replay()[1].request["body"], "activate");
        server.abort();
    }

    #[tokio::test]
    async fn scan_request_runs_poc_and_returns_structured_evidence() {
        let (target, server) = state_server().await;
        let scenarios = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("scenarios.xml");
        let request = serde_json::json!({
            "command": "scan",
            "target": format!("{target}/state"),
            "executionProfile": "intrusive-lab",
            "approvalMode": "bypass",
            "scenarioId": "A05-001",
            "scenariosFile": scenarios,
            "authorization": {
                "authorized": true,
                "labAuthorized": true,
                "isolatedLab": true,
                "scope": ["127.0.0.1"],
                "capabilities": [
                    "safe-http-probe", "intrusive-lab", "lab-http-request",
                    "lab-http:get", "lab-http:post", "lab-http:delete"
                ]
            },
            "poc": {
                "method": "POST",
                "path": "/state",
                "body": "activate",
                "expected_status": 201,
                "expected_body_contains": "active",
                "cleanup_method": "DELETE",
                "cleanup_path": "/state"
            }
        });
        let request: crate::protocol::WorkerRequest = serde_json::from_value(request).unwrap();
        let response = crate::worker::execute(request).await;
        assert!(response.ok, "{response:?}");
        let evidence = response.data.get("poc_evidence").unwrap();
        assert_eq!(evidence["before"]["body"], "inactive");
        assert_eq!(evidence["proof"]["status"], 201);
        assert_eq!(evidence["after"]["body"], "active");
        assert_eq!(evidence["cleanup"]["method"], "DELETE");
        assert_eq!(evidence["cleanup_after"]["body"], "inactive");
        assert_eq!(evidence["expected_status_matched"], true);
        assert_eq!(evidence["expected_body_matched"], true);
        server.abort();
    }

    #[tokio::test]
    async fn default_profile_rejects_poc_and_scope_blocks_other_hosts() {
        let (target, server) = state_server().await;
        let authorization = lab_authorization("127.0.0.1");
        let scope = ScopeGuard::new(&authorization.scope).unwrap();
        let poc = PocRequest {
            method: "POST".into(),
            path: "/state".into(),
            headers: Default::default(),
            body: None,
            expected_status: 201,
            expected_body_contains: None,
            cleanup_method: None,
            cleanup_path: None,
        };
        assert!(
            execute_poc(
                &target,
                &authorization,
                ExecutionProfile::Observation,
                &scope,
                &poc
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("blocked outside")
        );
        assert!(scope.check("http://127.0.0.2:18080").is_err());
        server.abort();
    }
}
