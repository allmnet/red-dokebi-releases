use crate::{lab::PocEvidence, protocol::ExecutionProfile, scenarios::Scenario};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingStage {
    Candidate,
    Verified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayExchange {
    pub step: u32,
    pub label: String,
    pub request: serde_json::Value,
    pub response: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingEvidence {
    pub tool: String,
    pub kind: String,
    pub observed: String,
    pub raw_excerpt: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replay: Vec<ReplayExchange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingVerification {
    pub status: String,
    pub criterion: String,
    pub expected_status_matched: Option<bool>,
    pub expected_body_matched: Option<bool>,
    pub state_change_observed: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported_claims: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub claim: String,
    pub stage: FindingStage,
    pub severity: String,
    pub confidence: String,
    pub category: String,
    pub cwe: Vec<String>,
    pub target: String,
    pub evidence: FindingEvidence,
    pub verification: FindingVerification,
    pub reproduction: Vec<String>,
    pub remediation: String,
    pub references: Vec<String>,
    pub module: String,
}

pub fn build_findings(
    target: &str,
    scenario: &Scenario,
    profile: ExecutionProfile,
    observation: &serde_json::Value,
    poc: Option<&PocEvidence>,
) -> Vec<Finding> {
    let candidate_stage = matches!(profile, ExecutionProfile::ControlledValidation)
        || matches!(profile, ExecutionProfile::IntrusiveLab);
    let candidate_note = if candidate_stage {
        "A controlled check collected evidence, but the evidence does not yet establish an impact claim."
    } else {
        "Safe observation collected evidence; it is not a verified vulnerability claim."
    };

    if let Some(poc) = poc {
        let state_change_observed = poc.before.body != poc.after.body;
        let verified =
            poc.expected_status_matched && poc.expected_body_matched && state_change_observed;
        let stage = if verified {
            FindingStage::Verified
        } else {
            FindingStage::Candidate
        };
        let claim = if verified {
            "The approved replay demonstrated the configured target state change.".into()
        } else {
            candidate_note.into()
        };
        let raw_excerpt = json!({
            "before": poc.before,
            "proof": poc.proof,
            "after": poc.after,
            "cleanup": poc.cleanup,
            "cleanup_after": poc.cleanup_after,
        })
        .to_string();
        return vec![Finding {
            id: format!("finding-{}", scenario.id.to_ascii_lowercase()),
            title: if verified {
                format!("{} — replay state change observed", scenario.title)
            } else {
                format!("{} — evidence requires review", scenario.title)
            },
            claim,
            stage,
            severity: "info".into(),
            confidence: if verified { "high" } else { "low" }.into(),
            category: scenario.category.clone().unwrap_or_else(|| "uncategorized".into()),
            cwe: Vec::new(),
            target: target.into(),
            evidence: FindingEvidence {
                tool: "lab-http-replay".into(),
                kind: "http-replay".into(),
                observed: format!(
                    "expected status matched: {}; expected body matched: {}; state changed: {}",
                    poc.expected_status_matched, poc.expected_body_matched, state_change_observed
                ),
                raw_excerpt,
                replay: poc.replay(),
            },
            verification: FindingVerification {
                status: if verified { "verified-replay" } else { "not-verified" }.into(),
                criterion: "Configured status and body expectations must match and the before/after responses must differ.".into(),
                expected_status_matched: Some(poc.expected_status_matched),
                expected_body_matched: Some(poc.expected_body_matched),
                state_change_observed: Some(state_change_observed),
                unsupported_claims: if verified {
                    vec![
                        "Exploit impact beyond the observed state change is not established.".into(),
                        "This evidence does not establish authorization bypass, data access, or code execution.".into(),
                    ]
                } else {
                    vec!["A vulnerability, exploitability, or impact is not established.".into()]
                },
            },
            reproduction: vec![
                "Replay only within the authorized scope and execution profile.".into(),
                "Repeat the captured request and compare before/after responses.".into(),
                "Run the captured cleanup request when applicable and verify the final state.".into(),
            ],
            remediation: scenario
                .remediation
                .clone()
                .unwrap_or_else(|| "Review the captured evidence before remediation.".into()),
            references: Vec::new(),
            module: "red-dokebi-rust-core".into(),
        }];
    }

    let status = observation
        .get("status")
        .and_then(serde_json::Value::as_u64)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".into());
    vec![Finding {
        id: format!("candidate-{}", scenario.id.to_ascii_lowercase()),
        title: format!("{} — evidence requires review", scenario.title),
        claim: candidate_note.into(),
        stage: FindingStage::Candidate,
        severity: "info".into(),
        confidence: "low".into(),
        category: scenario.category.clone().unwrap_or_else(|| "uncategorized".into()),
        cwe: Vec::new(),
        target: target.into(),
        evidence: FindingEvidence {
            tool: "safe-http-probe".into(),
            kind: "safe-observation".into(),
            observed: format!("Safe probe completed with response status {status}."),
            raw_excerpt: observation.to_string(),
            replay: observation_replay(observation),
        },
        verification: FindingVerification {
            status: "not-verified".into(),
            criterion: "A candidate becomes verified only after an independent replay establishes the configured evidence criterion.".into(),
            expected_status_matched: None,
            expected_body_matched: None,
            state_change_observed: None,
            unsupported_claims: vec![
                "A vulnerability, exploitability, or impact is not established by a safe observation alone.".into(),
            ],
        },
        reproduction: vec![
            "Repeat the non-destructive scenario check within the authorized scope.".into(),
            "Review the captured observation against the scenario's explicit evidence criterion.".into(),
        ],
        remediation: scenario
            .remediation
            .clone()
            .unwrap_or_else(|| "Review the captured evidence before remediation.".into()),
        references: Vec::new(),
        module: "red-dokebi-rust-core".into(),
    }]
}

fn observation_replay(observation: &serde_json::Value) -> Vec<ReplayExchange> {
    let Some(method) = observation.get("method") else {
        return Vec::new();
    };
    vec![ReplayExchange {
        step: 1,
        label: "safe-observation".into(),
        request: json!({
            "method": method,
            "url": observation.get("final_url").cloned().unwrap_or(serde_json::Value::Null),
            "headers": observation.get("request_headers").cloned().unwrap_or(serde_json::Value::Null),
            "body": observation.get("request_body").cloned().unwrap_or(serde_json::Value::Null),
        }),
        response: json!({
            "status": observation.get("status").cloned().unwrap_or(serde_json::Value::Null),
            "headers": observation.get("headers").cloned().unwrap_or(serde_json::Value::Null),
            "body": observation.get("body_excerpt").cloned().unwrap_or(serde_json::Value::Null),
        }),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lab::HttpEvidence;

    fn response(body: &str, status: u16) -> HttpEvidence {
        HttpEvidence {
            method: "GET".into(),
            url: "http://127.0.0.1/state".into(),
            status,
            headers: json!({"content-type":"text/plain"}),
            body: body.into(),
            body_truncated: false,
            request_headers: json!({}),
            request_body: None,
        }
    }

    fn scenario() -> Scenario {
        Scenario {
            id: "TEST-001".into(),
            title: "State check".into(),
            summary: None,
            description: None,
            why_it_matters: None,
            look_for: vec![],
            interpretation: None,
            false_positives: vec![],
            remediation: Some("Review".into()),
            keywords: vec![],
            category: Some("web".into()),
            check: "headers".into(),
            enabled: true,
            notes: None,
            tags: vec![],
            non_destructive: true,
        }
    }

    #[test]
    fn safe_observation_is_only_a_candidate() {
        let finding = build_findings(
            "https://example.test",
            &scenario(),
            ExecutionProfile::Observation,
            &json!({
                "method":"GET",
                "final_url":"https://example.test",
                "status":200,
                "headers":{},
                "body_excerpt":"ok",
                "request_headers":{},
                "request_body":null
            }),
            None,
        )
        .remove(0);
        assert_eq!(finding.stage, FindingStage::Candidate);
        assert_eq!(finding.verification.status, "not-verified");
        assert_eq!(finding.evidence.replay.len(), 1);
    }

    #[test]
    fn replay_is_verified_only_when_expectations_and_state_change_match() {
        let poc = PocEvidence {
            before: response("inactive", 200),
            proof: response("active", 201),
            after: response("active", 200),
            cleanup: None,
            cleanup_after: None,
            expected_status_matched: true,
            expected_body_matched: true,
        };
        let findings = build_findings(
            "http://127.0.0.1/state",
            &scenario(),
            ExecutionProfile::IntrusiveLab,
            &json!({}),
            Some(&poc),
        );
        assert_eq!(findings[0].stage, FindingStage::Verified);
        assert_eq!(findings[0].verification.state_change_observed, Some(true));
        assert_eq!(findings[0].evidence.replay.len(), 3);

        let no_change = PocEvidence {
            after: response("inactive", 200),
            ..poc
        };
        let finding = build_findings(
            "http://127.0.0.1/state",
            &scenario(),
            ExecutionProfile::IntrusiveLab,
            &json!({}),
            Some(&no_change),
        )
        .remove(0);
        assert_eq!(finding.stage, FindingStage::Candidate);
        assert_eq!(finding.verification.state_change_observed, Some(false));
    }
}
