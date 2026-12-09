use crate::evidence::{Finding, FindingStage};
use anyhow::bail;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateStage {
    Candidate,
    Verified,
    All,
}

impl GateStage {
    pub fn parse(value: Option<&str>) -> anyhow::Result<Self> {
        match value.unwrap_or("verified") {
            "candidate" => Ok(Self::Candidate),
            "verified" => Ok(Self::Verified),
            "all" => Ok(Self::All),
            other => bail!("unknown finding gate stage: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FindingGates {
    pub minimum_severity: Severity,
    pub minimum_confidence: Confidence,
    pub stage: GateStage,
}

impl FindingGates {
    pub fn parse(
        severity: Option<&str>,
        confidence: Option<&str>,
        stage: Option<&str>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            minimum_severity: Severity::parse(severity)?,
            minimum_confidence: Confidence::parse(confidence)?,
            stage: GateStage::parse(stage)?,
        })
    }

    pub fn failed_by(&self, findings: &[Finding]) -> Vec<Finding> {
        findings
            .iter()
            .filter(|finding| {
                let stage_matches = match self.stage {
                    GateStage::Candidate => finding.stage == FindingStage::Candidate,
                    GateStage::Verified => finding.stage == FindingStage::Verified,
                    GateStage::All => true,
                };
                stage_matches
                    && Severity::parse(Some(&finding.severity))
                        .is_ok_and(|value| value >= self.minimum_severity)
                    && Confidence::parse(Some(&finding.confidence))
                        .is_ok_and(|value| value >= self.minimum_confidence)
            })
            .cloned()
            .collect()
    }
}

impl Default for FindingGates {
    fn default() -> Self {
        Self {
            minimum_severity: Severity::Info,
            minimum_confidence: Confidence::Low,
            stage: GateStage::Verified,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(value: Option<&str>) -> anyhow::Result<Self> {
        match value.unwrap_or("info").to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => bail!("unknown severity: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn parse(value: Option<&str>) -> anyhow::Result<Self> {
        match value.unwrap_or("low").to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            other => bail!("unknown confidence: {other}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates_candidates_and_verified_findings_independently() {
        let candidate = Finding {
            stage: FindingStage::Candidate,
            severity: "medium".into(),
            confidence: "medium".into(),
            ..sample()
        };
        let verified = Finding {
            stage: FindingStage::Verified,
            severity: "high".into(),
            confidence: "high".into(),
            ..sample()
        };
        let verified_gate =
            FindingGates::parse(Some("high"), Some("medium"), Some("verified")).unwrap();
        assert_eq!(
            verified_gate
                .failed_by(&[candidate.clone(), verified.clone()])
                .len(),
            1
        );
        let all_gate = FindingGates::parse(Some("medium"), Some("medium"), Some("all")).unwrap();
        assert_eq!(all_gate.failed_by(&[candidate, verified]).len(), 2);
    }

    fn sample() -> Finding {
        Finding {
            id: "test".into(),
            title: "Test".into(),
            claim: "test".into(),
            stage: FindingStage::Candidate,
            severity: "info".into(),
            confidence: "low".into(),
            category: "test".into(),
            cwe: vec![],
            target: "https://example.test".into(),
            evidence: crate::evidence::FindingEvidence {
                tool: "test".into(),
                kind: "test".into(),
                observed: "test".into(),
                raw_excerpt: "{}".into(),
                replay: vec![],
            },
            verification: crate::evidence::FindingVerification {
                status: "not-verified".into(),
                criterion: "test".into(),
                expected_status_matched: None,
                expected_body_matched: None,
                state_change_observed: None,
                unsupported_claims: vec![],
            },
            reproduction: vec![],
            remediation: String::new(),
            references: vec![],
            module: "test".into(),
        }
    }
}
