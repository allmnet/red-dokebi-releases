use crate::{
    protocol::BrowserToolRequest,
    safety::{ScopeGuard, check_capabilities},
};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

pub async fn execute(id: Option<&str>, request: &BrowserToolRequest) -> anyhow::Result<Value> {
    validate(request)?;
    if request.dry_run {
        return Ok(plan(request));
    }

    let executable = std::env::var("RED_DOKEBI_BROWSER_EXECUTABLE")
        .map_err(|_| anyhow::anyhow!("browser adapter executable is not configured"))?;
    let entry = std::env::var("RED_DOKEBI_BROWSER_ENTRY")
        .map_err(|_| anyhow::anyhow!("browser adapter entrypoint is not configured"))?;
    let profile = std::env::var("RED_DOKEBI_BROWSER_PROFILE_DIR")
        .map_err(|_| anyhow::anyhow!("persistent browser profile is not configured"))?;
    if !Path::new(&executable).is_absolute()
        || !Path::new(&entry).is_absolute()
        || !Path::new(&profile).is_absolute()
    {
        anyhow::bail!("browser adapter paths must be absolute");
    }
    if !Path::new(&executable).is_file() || !Path::new(&entry).is_file() {
        anyhow::bail!("configured browser adapter is unavailable");
    }

    let wire = json!({
        "id": id,
        "command": "browser",
        "action": request.action,
        "url": request.url,
        "selector": request.selector,
        "value": request.value,
        "authorization": request.authorization,
        "execution_profile": request.execution_profile,
        "dry_run": request.dry_run,
        "timeout_ms": request.timeout_ms.unwrap_or(20_000),
        "request_log_limit": request.request_log_limit.unwrap_or(100),
        "screenshot_name": request.screenshot_name
    });
    let mut command = Command::new(executable);
    command
        .arg(entry)
        .env("ELECTRON_RUN_AS_NODE", "1")
        .env("RED_DOKEBI_BROWSER_PROFILE_DIR", &profile)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("browser adapter stdin unavailable"))?;
    stdin
        .write_all(serde_json::to_vec(&wire)?.as_slice())
        .await?;
    stdin.write_all(b"\n").await?;
    drop(stdin);
    let timeout_ms = request.timeout_ms.unwrap_or(20_000).clamp(1_000, 60_000);
    let output = tokio::time::timeout(
        Duration::from_millis(timeout_ms.saturating_add(5_000)),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("browser adapter timed out"))??;
    let response: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| anyhow::anyhow!("invalid browser adapter response: {error}"))?;
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        let message = response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("browser adapter failed");
        anyhow::bail!("{message}");
    }
    Ok(response)
}

fn validate(request: &BrowserToolRequest) -> anyhow::Result<()> {
    if !request.authorization.authorized {
        anyhow::bail!("explicit browser authorization is required");
    }
    let guard = ScopeGuard::new(&request.authorization.scope)?;
    guard.check(&request.url)?;
    let interactive = matches!(request.action.as_str(), "click" | "fill");
    match request.action.as_str() {
        "navigate" | "screenshot" => check_capabilities(
            &request.authorization,
            request.execution_profile,
            &["browser-read".to_string()],
        )?,
        "click" | "fill" => {
            if request.execution_profile == crate::protocol::ExecutionProfile::Observation
                || !request.authorization.lab_authorized
            {
                anyhow::bail!("browser interaction requires controlled authorization");
            }
            check_capabilities(
                &request.authorization,
                request.execution_profile,
                &["browser-interact".to_string()],
            )?
        }
        _ => anyhow::bail!("unsupported browser action: {}", request.action),
    }
    if matches!(request.action.as_str(), "click" | "fill") && request.selector.is_none() {
        anyhow::bail!("{} requires a selector", request.action);
    }
    if request.action == "fill" && request.value.is_none() {
        anyhow::bail!("fill requires a value");
    }
    if interactive && request.selector.as_deref().map(str::len).unwrap_or(0) > 2_048 {
        anyhow::bail!("browser selector exceeds 2048 bytes");
    }
    if request.value.as_deref().map(str::len).unwrap_or(0) > 64 * 1024 {
        anyhow::bail!("browser fill value exceeds 64KB");
    }
    Ok(())
}

fn plan(request: &BrowserToolRequest) -> Value {
    let mut output = json!({
        "action": request.action,
        "url": sanitize_url(&request.url),
        "scope": request.authorization.scope,
        "requires_interaction": matches!(request.action.as_str(), "click" | "fill"),
        "persistent_profile": true,
        "dry_run": true
    });
    if let Some(selector) = &request.selector {
        output
            .as_object_mut()
            .expect("plan object")
            .insert("selector".into(), json!(selector));
    }
    output
}

fn sanitize_url(raw: &str) -> String {
    let Ok(mut url) = url::Url::parse(raw) else {
        return "[INVALID URL]".into();
    };
    url.set_username("").ok();
    url.set_password(None).ok();
    let pairs = url
        .query_pairs()
        .map(|(key, value)| {
            let normalized = key.to_ascii_lowercase();
            let sensitive = normalized.contains("password")
                || normalized.contains("passwd")
                || normalized.contains("token")
                || normalized.contains("secret")
                || normalized.contains("api_key")
                || normalized.contains("apikey")
                || normalized.contains("authorization")
                || normalized.contains("session")
                || normalized.contains("cookie");
            (
                key.into_owned(),
                if sensitive {
                    "[REDACTED]".into()
                } else {
                    value.into_owned()
                },
            )
        })
        .collect::<Vec<_>>();
    url.query_pairs_mut().clear().extend_pairs(pairs);
    url.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Authorization, ExecutionProfile};

    #[tokio::test]
    async fn browser_dry_run_does_not_require_bridge_or_render_value() {
        let request = BrowserToolRequest {
            action: "fill".into(),
            url: "https://example.test/login".into(),
            selector: Some("#password".into()),
            value: Some("never-render-this".into()),
            authorization: Authorization {
                authorized: true,
                lab_authorized: true,
                scope: vec!["example.test".into()],
                capabilities: vec!["browser-interact".into()],
                ..Default::default()
            },
            execution_profile: ExecutionProfile::ControlledValidation,
            dry_run: true,
            timeout_ms: None,
            request_log_limit: None,
            screenshot_name: None,
        };
        let rendered = serde_json::to_string(&execute(None, &request).await.unwrap()).unwrap();
        assert!(rendered.contains("\"dry_run\":true"));
        assert!(!rendered.contains("never-render-this"));
    }

    #[tokio::test]
    async fn real_browser_action_fails_closed_without_bridge() {
        let request = BrowserToolRequest {
            action: "navigate".into(),
            url: "https://example.test/".into(),
            selector: None,
            value: None,
            authorization: Authorization {
                authorized: true,
                scope: vec!["example.test".into()],
                capabilities: vec!["browser-read".into()],
                ..Default::default()
            },
            execution_profile: ExecutionProfile::Observation,
            dry_run: false,
            timeout_ms: None,
            request_log_limit: None,
            screenshot_name: None,
        };
        let error = execute(None, &request).await.unwrap_err().to_string();
        assert!(error.contains("not configured") || error.contains("absolute"));
    }
}
