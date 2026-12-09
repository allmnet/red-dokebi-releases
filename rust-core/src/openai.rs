use crate::models::ProviderConfig;
use crate::safety::redact;
use serde_json::json;

pub async fn complete(
    config: &ProviderConfig,
    system: &str,
    user: &str,
    max_tokens: u32,
) -> anyhow::Result<String> {
    if config.provider.to_ascii_lowercase() != "openai-compatible" {
        anyhow::bail!("unsupported provider: {}", config.provider);
    }
    let base_url = url::Url::parse(&config.base_url)?;
    if !matches!(base_url.scheme(), "http" | "https") {
        anyhow::bail!("provider base URL must use http or https");
    }
    let endpoint = format!("{}/chat/completions", config.base_url.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(
            config.timeout_seconds.max(1),
        ))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut request = client.post(endpoint).json(&json!({
        "model": config.model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ],
        "temperature": 0.1,
        "max_tokens": max_tokens
    }));
    if let Some(token) = config.token_value() {
        request = request.bearer_auth(token);
    }
    let response = request
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("provider request failed: {}", redact(&e.to_string())))?;
    let status = response.status();
    let value: serde_json::Value = response.json().await?;
    if !status.is_success() {
        anyhow::bail!(
            "provider returned {}: {}",
            status,
            redact(&value.to_string())
        );
    }
    let content = value
        .pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            anyhow::anyhow!("provider response did not contain choices[0].message.content")
        })?;
    Ok(redact(content))
}

pub async fn complete_with_fallback(
    config: &ProviderConfig,
    system: &str,
    user: &str,
    max_tokens: u32,
) -> anyhow::Result<(String, Vec<String>)> {
    let mut errors = Vec::new();
    let mut attempted = Vec::new();
    try_provider(
        config,
        system,
        user,
        max_tokens,
        &mut attempted,
        &mut errors,
    )
    .await
}

async fn try_provider(
    config: &ProviderConfig,
    system: &str,
    user: &str,
    max_tokens: u32,
    attempted: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> anyhow::Result<(String, Vec<String>)> {
    attempted.push(format!("{}:{}", config.provider, config.model));
    match complete(config, system, user, max_tokens).await {
        Ok(output) => return Ok((output, attempted.clone())),
        Err(error) => errors.push(redact(&error.to_string())),
    }
    for fallback in &config.fallbacks {
        if attempted.len() >= 8 {
            break;
        }
        if let Ok(result) = Box::pin(try_provider(
            fallback, system, user, max_tokens, attempted, errors,
        ))
        .await
        {
            return Ok(result);
        }
    }
    anyhow::bail!("all model providers failed: {}", errors.join(" | "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn server(status: &str, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let body = body.to_string();
        let status = status.to_string();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 8192];
            let _ = socket.read(&mut request).await.unwrap();
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        format!("http://{address}/v1")
    }

    fn provider(base_url: String, fallbacks: Vec<ProviderConfig>) -> ProviderConfig {
        ProviderConfig {
            provider: "openai-compatible".into(),
            gguf_path: None,
            base_url,
            model: "test".into(),
            token: None,
            token_env: None,
            timeout_seconds: 2,
            max_context_tokens: None,
            fallbacks,
        }
    }

    #[tokio::test]
    async fn completion_uses_explicit_provider_fallback() {
        let failed = server("503 Service Unavailable", r#"{"error":"offline"}"#).await;
        let healthy = server(
            "200 OK",
            r#"{"choices":[{"message":{"content":"fallback-ok"}}]}"#,
        )
        .await;
        let config = provider(failed, vec![provider(healthy, vec![])]);

        let (output, attempts) = complete_with_fallback(&config, "system", "user", 16)
            .await
            .unwrap();
        assert_eq!(output, "fallback-ok");
        assert_eq!(attempts.len(), 2);
    }
}
