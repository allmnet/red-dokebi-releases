use crate::{
    policy::RequestBudget,
    safety::{ScopeGuard, redact},
};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Map;
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub target: String,
    pub final_url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub headers: serde_json::Value,
    pub body_excerpt: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    #[serde(default)]
    pub request_headers: serde_json::Value,
}

pub async fn safe_http(
    target: &str,
    check: &str,
    scope: &ScopeGuard,
) -> anyhow::Result<Observation> {
    safe_http_impl(target, check, scope, None).await
}

pub async fn safe_http_with_budget(
    target: &str,
    check: &str,
    scope: &ScopeGuard,
    budget: &RequestBudget,
) -> anyhow::Result<Observation> {
    safe_http_impl(target, check, scope, Some(budget)).await
}

async fn safe_http_impl(
    target: &str,
    check: &str,
    scope: &ScopeGuard,
    budget: Option<&RequestBudget>,
) -> anyhow::Result<Observation> {
    let url = scope.check(target)?;
    let mut request_url = url.clone();
    if matches!(check, "security_txt" | "robots") {
        request_url = url.join(if check == "robots" {
            "/robots.txt"
        } else {
            "/.well-known/security.txt"
        })?;
        scope.check(request_url.as_str())?;
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .user_agent("red-dokebi-rust-core/0.1 authorized-safe-probe")
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut response = None;
    for attempt in 0..6 {
        if let Some(budget) = budget
            && !budget.acquire("safe-http-probe", &request_url).await?
        {
            return Ok(Observation {
                target: target.into(),
                final_url: request_url.to_string(),
                status: 0,
                content_type: None,
                headers: serde_json::json!({}),
                body_excerpt: "[DRY RUN: no request sent]".into(),
                method: "GET".into(),
                request_body: None,
                request_headers: serde_json::json!({
                    "user-agent": "red-dokebi-rust-core/0.1 authorized-safe-probe",
                    "dry_run": true
                }),
            });
        }
        let candidate = client.get(request_url.clone()).send().await?;
        if !candidate.status().is_redirection() {
            response = Some(candidate);
            break;
        }
        if attempt == 5 {
            anyhow::bail!("redirect limit exceeded");
        }
        let location = candidate
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| anyhow::anyhow!("redirect response missing Location"))?;
        request_url = scope.check(request_url.join(location)?.as_str())?;
    }
    let response =
        response.ok_or_else(|| anyhow::anyhow!("safe HTTP probe produced no response"))?;
    let final_url = scope.check(response.url().as_str())?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.text().await.unwrap_or_default();
    Ok(Observation {
        target: target.into(),
        final_url: final_url.to_string(),
        status,
        content_type: header(&headers, "content-type"),
        headers: safe_headers(&headers),
        body_excerpt: redact(&body.chars().take(1600).collect::<String>()),
        method: "GET".into(),
        request_body: None,
        request_headers: serde_json::json!({
            "user-agent": "red-dokebi-rust-core/0.1 authorized-safe-probe"
        }),
    })
}

fn safe_headers(headers: &HeaderMap) -> serde_json::Value {
    let names = [
        "server",
        "x-powered-by",
        "content-type",
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    ];
    let mut map = Map::new();
    for name in names {
        map.insert(
            name.into(),
            serde_json::Value::String(header(headers, name).unwrap_or_else(|| "MISSING".into())),
        );
    }
    let cookies: Vec<_> = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(cookie_flags)
        .collect();
    map.insert("set-cookie-flags".into(), serde_json::json!(cookies));
    serde_json::Value::Object(map)
}

fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(redact)
}

fn cookie_flags(raw: &str) -> String {
    let name = raw
        .split(';')
        .next()
        .unwrap_or("")
        .split('=')
        .next()
        .unwrap_or("cookie")
        .trim();
    let lower = raw.to_ascii_lowercase();
    format!(
        "{}=[REDACTED]; Secure={}; HttpOnly={}; SameSite={}",
        name,
        lower.split(';').skip(1).any(|v| v.trim() == "secure"),
        lower.split(';').skip(1).any(|v| v.trim() == "httponly"),
        lower
            .split(';')
            .skip(1)
            .find_map(|v| v.trim().strip_prefix("samesite="))
            .unwrap_or("MISSING")
    )
}
