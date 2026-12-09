use crate::{
    policy::check_rules,
    protocol::{Authorization, ExecutionProfile, RulesOfEngagement},
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeGuard {
    allowed_hosts: Vec<String>,
    rules: RulesOfEngagement,
}

impl ScopeGuard {
    pub fn new(scope: &[String]) -> anyhow::Result<Self> {
        Self::with_rules(scope, RulesOfEngagement::default())
    }

    pub fn with_rules(scope: &[String], rules: RulesOfEngagement) -> anyhow::Result<Self> {
        crate::policy::validate_rules(&rules)?;
        let mut hosts = Vec::new();
        for raw in scope {
            let host = host_from_reference(raw)?;
            hosts.push(host.to_ascii_lowercase());
        }
        if hosts.is_empty() {
            anyhow::bail!("explicit non-empty scope is required");
        }
        Ok(Self {
            allowed_hosts: hosts,
            rules,
        })
    }

    pub fn check(&self, target: &str) -> anyhow::Result<Url> {
        let url = Url::parse(target)?;
        if !matches!(url.scheme(), "http" | "https") {
            anyhow::bail!("only http and https targets are allowed");
        }
        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("target has no host"))?
            .to_ascii_lowercase();
        if !self
            .allowed_hosts
            .iter()
            .any(|allowed| host == *allowed || host.ends_with(&format!(".{allowed}")))
        {
            anyhow::bail!("target host is outside explicit scope");
        }
        if url.username() != "" || url.password().is_some() {
            anyhow::bail!("credentials in target URLs are not allowed");
        }
        check_rules(&self.rules, &url)?;
        Ok(url)
    }
}

fn host_from_reference(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if let Ok(url) = Url::parse(trimmed) {
        return url
            .host_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("scope URL has no host"));
    }
    if trimmed.contains('/') || trimmed.contains(':') || trimmed.contains('@') {
        anyhow::bail!("scope entries must be host names or full URLs");
    }
    Ok(trimmed.trim_end_matches('.').to_string())
}

pub fn preflight(
    target: &str,
    auth: &Authorization,
    profile: ExecutionProfile,
) -> anyhow::Result<ScopeGuard> {
    preflight_with_rules(target, auth, profile, RulesOfEngagement::default())
}

pub fn preflight_with_rules(
    target: &str,
    auth: &Authorization,
    profile: ExecutionProfile,
    rules: RulesOfEngagement,
) -> anyhow::Result<ScopeGuard> {
    if !auth.authorized {
        anyhow::bail!("explicit authorization is required");
    }
    let guard = ScopeGuard::with_rules(&auth.scope, rules)?;
    guard.check(target)?;
    let capabilities: HashSet<String> = auth
        .capabilities
        .iter()
        .map(|v| v.to_ascii_lowercase())
        .collect();
    if !capabilities.contains("safe-http-probe") {
        anyhow::bail!("capability safe-http-probe is required");
    }
    if profile == ExecutionProfile::IntrusiveLab
        && (!auth.isolated_lab || !auth.lab_authorized || !capabilities.contains("intrusive-lab"))
    {
        anyhow::bail!(
            "intrusive operations require isolated-lab mode, explicit lab authorization, scope, and intrusive-lab capability"
        );
    }
    if profile == ExecutionProfile::ControlledValidation && !auth.lab_authorized {
        anyhow::bail!("controlled validation requires explicit lab authorization");
    }
    Ok(guard)
}

pub fn check_capabilities(
    auth: &Authorization,
    profile: ExecutionProfile,
    requested: &[String],
) -> anyhow::Result<()> {
    let allowed: HashSet<String> = auth
        .capabilities
        .iter()
        .map(|v| v.to_ascii_lowercase())
        .collect();
    for capability in requested {
        let normalized = capability.to_ascii_lowercase();
        let controlled_allowed = matches!(profile, ExecutionProfile::ControlledValidation)
            && (normalized == "lab-http-request"
                || normalized == "browser-interact"
                || normalized.starts_with("lab-http:post")
                || normalized.starts_with("lab-http:put")
                || normalized.starts_with("lab-http:patch")
                || normalized.starts_with("lab-http:get")
                || normalized.starts_with("lab-http:head")
                || normalized.starts_with("lab-http:delete"));
        let non_intrusive = matches!(
            normalized.as_str(),
            "safe-http-probe" | "browser-read" | "file-read" | "source-read"
        );
        if !non_intrusive && profile != ExecutionProfile::IntrusiveLab && !controlled_allowed {
            anyhow::bail!("capability '{capability}' is blocked in the selected impact profile");
        }
        if !allowed.contains(&normalized) {
            anyhow::bail!("capability '{capability}' was not explicitly granted");
        }
    }
    Ok(())
}

pub fn redact(input: &str) -> String {
    let mut output = input.to_string();
    for marker in [
        "api_key",
        "api-key",
        "apikey",
        "authorization",
        "bearer",
        "token",
        "secret",
        "password",
        "passwd",
        "cookie",
        "private_key",
        "access_key",
    ] {
        output = redact_marker(&output, marker);
    }
    output
}

fn redact_marker(input: &str, marker: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let marker = marker.to_ascii_lowercase();
    let Some(start) = lower.find(&marker) else {
        return input.to_string();
    };
    let tail_start = start + marker.len();
    let tail = &input[tail_start..];
    let trimmed = tail.trim_start();
    let prefix = tail.len() - trimmed.len();
    let separator = if trimmed.starts_with([':', '=']) {
        1
    } else if marker == "bearer" {
        0
    } else {
        return input.to_string();
    };
    let value_start = tail_start + prefix + separator;
    let after = input[value_start..]
        .trim_start_matches([' ', '"'])
        .to_string();
    let removed = input[value_start..].len() - after.len();
    let start_value = value_start + removed;
    let end = input[start_value..]
        .find(|c| c == '\n' || c == '\r' || c == ',' || c == '}' || c == '&' || c == '"')
        .map(|v| start_value + v)
        .unwrap_or(input.len());
    format!("{}[REDACTED]{}", &input[..start_value], &input[end..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> Authorization {
        Authorization {
            authorized: true,
            scope: vec!["example.test".into()],
            ..Default::default()
        }
    }

    #[test]
    fn scope_is_explicit_and_boundary_aware() {
        let guard = ScopeGuard::new(&vec!["example.test".into()]).unwrap();
        assert!(guard.check("https://app.example.test/a").is_ok());
        assert!(guard.check("https://example.test.evil.invalid/a").is_err());
        assert!(ScopeGuard::new(&[]).is_err());
    }

    #[test]
    fn intrusive_requires_all_locks() {
        assert!(
            preflight(
                "https://example.test",
                &auth(),
                ExecutionProfile::IntrusiveLab
            )
            .is_err()
        );
        let mut unlocked = auth();
        unlocked.lab_authorized = true;
        unlocked.isolated_lab = true;
        unlocked.capabilities.push("safe-http-probe".into());
        unlocked.capabilities.push("intrusive-lab".into());
        assert!(
            preflight(
                "https://example.test",
                &unlocked,
                ExecutionProfile::IntrusiveLab
            )
            .is_ok()
        );
    }

    #[test]
    fn secrets_are_redacted() {
        let value = "Authorization: Bearer very-secret\napi_key=abc token: xyz";
        let redacted = redact(value);
        assert!(!redacted.contains("very-secret"));
        assert!(!redacted.contains("abc"));
        assert!(!redacted.contains("xyz"));
    }
}
