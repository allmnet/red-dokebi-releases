use crate::protocol::{AuthorizationProfiles, RulesOfEngagement};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use url::Url;

pub async fn load_authorization_profile(
    path: Option<&str>,
    target: &str,
) -> anyhow::Result<Option<ResolvedAuthorizationProfile>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let path = std::path::Path::new(path);
    if path.extension().and_then(|value| value.to_str()) != Some("json") {
        anyhow::bail!("authorization profiles config must be a local .json file");
    }
    let bytes = tokio::fs::read(path).await?;
    let config: AuthorizationProfiles = serde_json::from_slice(&bytes)?;
    let matches = config
        .profiles
        .into_iter()
        .filter(|profile| target_matches(target, &profile.targets))
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [] => anyhow::bail!("no authorization profile explicitly matches target"),
        [profile] => Ok(Some(ResolvedAuthorizationProfile {
            name: profile.name.clone(),
            authorization: profile.authorization.clone(),
            rules: profile.rules_of_engagement.clone(),
        })),
        _ => anyhow::bail!(
            "multiple authorization profiles match target; profile selection is ambiguous"
        ),
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedAuthorizationProfile {
    pub name: String,
    pub authorization: crate::protocol::Authorization,
    pub rules: Option<RulesOfEngagement>,
}

fn target_matches(target: &str, selectors: &[String]) -> bool {
    let Ok(url) = Url::parse(target) else {
        return selectors
            .iter()
            .any(|selector| selector.trim() == target.trim());
    };
    selectors.iter().any(|selector| {
        let selector = selector.trim();
        if let Ok(expected) = Url::parse(selector) {
            expected.scheme() == url.scheme()
                && expected.host_str() == url.host_str()
                && expected.port_or_known_default() == url.port_or_known_default()
                && path_prefix_matches(url.path(), expected.path())
        } else {
            let expected = selector.trim_end_matches('.').to_ascii_lowercase();
            url.host_str()
                .map(|host| {
                    host.to_ascii_lowercase() == expected
                        || host.to_ascii_lowercase().ends_with(&format!(".{expected}"))
                })
                .unwrap_or(false)
        }
    })
}

fn path_prefix_matches(value: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    value == prefix
        || value.starts_with(prefix)
            && value
                .as_bytes()
                .get(prefix.len())
                .is_some_and(|byte| *byte == b'/')
}

pub fn validate_rules(rules: &RulesOfEngagement) -> anyhow::Result<()> {
    if rules.rate_limit_per_second == 0 {
        anyhow::bail!("rules of engagement rate_limit_per_second must be at least 1");
    }
    if rules.max_requests == 0 || rules.max_attempts == 0 {
        anyhow::bail!("rules of engagement request and attempt limits must be at least 1");
    }
    if rules.max_requests > 10_000 || rules.max_attempts > 10_000 {
        anyhow::bail!("rules of engagement limits exceed the production safety ceiling");
    }
    if rules.max_requests > rules.max_attempts {
        anyhow::bail!("rules of engagement max_requests cannot exceed max_attempts");
    }
    for value in rules
        .avoid_urls
        .iter()
        .chain(&rules.focus_urls)
        .chain(&rules.avoid_paths)
        .chain(&rules.focus_paths)
    {
        if value.trim().is_empty() || value.len() > 2_048 || value.contains('\0') {
            anyhow::bail!("rules of engagement contains an invalid URL/path selector");
        }
    }
    Ok(())
}

pub fn check_rules(rules: &RulesOfEngagement, url: &Url) -> anyhow::Result<()> {
    let full = url.as_str();
    let path = url.path();
    let matches = |selector: &str, value: &str| {
        let prefix = selector.trim_end_matches('/');
        value == prefix
            || value.starts_with(prefix)
                && value
                    .as_bytes()
                    .get(prefix.len())
                    .is_some_and(|b| matches!(*b, b'/' | b'?' | b'#'))
    };
    let avoid_url = rules.avoid_urls.iter().any(|item| {
        if let Ok(expected) = Url::parse(item) {
            let prefix = expected.as_str().trim_end_matches('/');
            full == prefix
                || full.starts_with(prefix)
                    && full
                        .as_bytes()
                        .get(prefix.len())
                        .is_some_and(|b| matches!(*b, b'/' | b'?' | b'#'))
        } else {
            matches(item, full)
        }
    });
    let avoid_path = rules.avoid_paths.iter().any(|item| matches(item, path));
    if avoid_url || avoid_path {
        anyhow::bail!("request URL is explicitly excluded by rules of engagement");
    }
    let focus_url = rules.focus_urls.is_empty()
        || rules.focus_urls.iter().any(|item| {
            if let Ok(expected) = Url::parse(item) {
                let prefix = expected.as_str().trim_end_matches('/');
                full == prefix
                    || full.starts_with(prefix)
                        && full
                            .as_bytes()
                            .get(prefix.len())
                            .is_some_and(|b| matches!(*b, b'/' | b'?' | b'#'))
            } else {
                matches(item, full)
            }
        });
    let focus_path =
        rules.focus_paths.is_empty() || rules.focus_paths.iter().any(|item| matches(item, path));
    if !focus_url || !focus_path {
        anyhow::bail!("request URL is outside the focused rules-of-engagement scope");
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct RequestBudget {
    rules: RulesOfEngagement,
    state: Arc<Mutex<BudgetState>>,
}

#[derive(Debug, Default)]
struct BudgetState {
    attempts: u32,
    requests: u32,
    blocked: u32,
    last_request: Option<Instant>,
    attempts_by_operation: HashMap<String, u32>,
}

impl RequestBudget {
    pub fn new(rules: RulesOfEngagement) -> anyhow::Result<Self> {
        validate_rules(&rules)?;
        Ok(Self {
            rules,
            state: Arc::new(Mutex::new(BudgetState::default())),
        })
    }

    pub fn rules(&self) -> &RulesOfEngagement {
        &self.rules
    }

    pub async fn acquire(&self, operation: &str, url: &Url) -> anyhow::Result<bool> {
        check_rules(&self.rules, url)?;
        self.acquire_operation(operation).await
    }

    pub async fn acquire_operation(&self, operation: &str) -> anyhow::Result<bool> {
        let mut state = self.state.lock().await;
        state.attempts = state.attempts.saturating_add(1);
        *state
            .attempts_by_operation
            .entry(operation.to_string())
            .or_default() += 1;
        if state.attempts > self.rules.max_attempts {
            state.blocked += 1;
            anyhow::bail!("rules of engagement max attempts exhausted");
        }
        if self.rules.dry_run {
            state.blocked += 1;
            return Ok(false);
        }
        if state.requests >= self.rules.max_requests {
            state.blocked += 1;
            anyhow::bail!("rules of engagement max requests exhausted");
        }
        let interval = Duration::from_secs_f64(1.0 / self.rules.rate_limit_per_second as f64);
        if let Some(last) = state.last_request {
            let elapsed = last.elapsed();
            if elapsed < interval {
                tokio::time::sleep(interval - elapsed).await;
            }
        }
        state.requests += 1;
        state.last_request = Some(Instant::now());
        Ok(true)
    }

    pub async fn summary(&self) -> BudgetSummary {
        let state = self.state.lock().await;
        BudgetSummary {
            requests_sent: state.requests,
            attempts: state.attempts,
            blocked: state.blocked,
            requests_remaining: self.rules.max_requests.saturating_sub(state.requests),
            attempts_remaining: self.rules.max_attempts.saturating_sub(state.attempts),
            dry_run: self.rules.dry_run,
            attempts_by_operation: state.attempts_by_operation.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BudgetSummary {
    pub requests_sent: u32,
    pub attempts: u32,
    pub blocked: u32,
    pub requests_remaining: u32,
    pub attempts_remaining: u32,
    pub dry_run: bool,
    pub attempts_by_operation: HashMap<String, u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn focus_and_avoid_rules_are_boundary_preserving() {
        let rules = RulesOfEngagement {
            focus_paths: vec!["/api".into()],
            avoid_paths: vec!["/api/admin".into()],
            ..Default::default()
        };
        assert!(check_rules(&rules, &Url::parse("https://example.test/api/x").unwrap()).is_ok());
        assert!(
            check_rules(
                &rules,
                &Url::parse("https://example.test/api/admin").unwrap()
            )
            .is_err()
        );
        assert!(check_rules(&rules, &Url::parse("https://example.test/web").unwrap()).is_err());
    }

    #[tokio::test]
    async fn dry_run_and_limits_are_accounted() {
        let budget = RequestBudget::new(RulesOfEngagement {
            dry_run: true,
            max_requests: 1,
            max_attempts: 2,
            ..Default::default()
        })
        .unwrap();
        let url = Url::parse("https://example.test/api").unwrap();
        assert!(!budget.acquire("http.get", &url).await.unwrap());
        assert!(!budget.acquire("http.get", &url).await.unwrap());
        assert!(budget.acquire("http.get", &url).await.is_err());
        let summary = budget.summary().await;
        assert_eq!(summary.requests_sent, 0);
        assert_eq!(summary.attempts, 3);
        assert!(summary.blocked >= 3);
    }

    #[test]
    fn authorization_selectors_are_host_and_path_bounded() {
        assert!(target_matches(
            "https://api.example.test/v1/items",
            &["api.example.test".into()]
        ));
        assert!(!target_matches(
            "https://example.test.evil.invalid/v1",
            &["example.test".into()]
        ));
        assert!(target_matches(
            "https://example.test/api/items",
            &["https://example.test/api".into()]
        ));
        assert!(!target_matches(
            "https://example.test/apix",
            &["https://example.test/api".into()]
        ));
    }
}
