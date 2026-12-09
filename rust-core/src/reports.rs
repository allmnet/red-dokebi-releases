use crate::evidence::{Finding, FindingStage};
use anyhow::Context;
use serde_json::{Map, Value, json};
use std::path::Path;

pub async fn write(
    dir: &Path,
    report: &Value,
    findings: &[Finding],
) -> anyhow::Result<Map<String, Value>> {
    tokio::fs::create_dir_all(dir)
        .await
        .with_context(|| format!("cannot create report directory {}", dir.display()))?;
    let report_path = dir.join("report.json");
    let markdown_path = dir.join("report.md");
    let sarif_path = dir.join("findings.sarif");
    tokio::fs::write(&report_path, serde_json::to_vec_pretty(report)?).await?;
    tokio::fs::write(&markdown_path, render_markdown(report, findings)).await?;
    tokio::fs::write(
        &sarif_path,
        serde_json::to_vec_pretty(&render_sarif(report, findings))?,
    )
    .await?;
    Ok(Map::from_iter([
        ("report_json".into(), json!(report_path.to_string_lossy())),
        (
            "report_markdown".into(),
            json!(markdown_path.to_string_lossy()),
        ),
        ("report_sarif".into(), json!(sarif_path.to_string_lossy())),
    ]))
}

fn render_markdown(report: &Value, findings: &[Finding]) -> String {
    let mut out = String::from("# Red Dokebi evidence report\n\n");
    out.push_str("> Claims are limited to captured evidence. Candidate findings are not verified vulnerability claims.\n\n");
    push_field(&mut out, "Target", report.get("target"));
    push_field(
        &mut out,
        "Scenario",
        report.get("scenario").and_then(|v| v.get("title")),
    );
    push_field(
        &mut out,
        "Execution profile",
        report.get("execution_profile"),
    );
    out.push_str("\n## Summary\n\n");
    let verified = findings
        .iter()
        .filter(|finding| finding.stage == FindingStage::Verified)
        .count();
    out.push_str(&format!(
        "- {} candidate finding(s)\n- {} verified replay finding(s)\n\n",
        findings
            .iter()
            .filter(|finding| finding.stage == FindingStage::Candidate)
            .count(),
        verified
    ));
    out.push_str("## Findings\n\n");
    for finding in findings {
        out.push_str(&format!(
            "### {} ({:?})\n\n**Claim:** {}\n\n**Verification:** {}\n\n**Evidence:** {}\n\n",
            escape(&finding.title),
            finding.stage,
            escape(&finding.claim),
            escape(&finding.verification.status),
            escape(&finding.evidence.observed)
        ));
        if !finding.verification.unsupported_claims.is_empty() {
            out.push_str("**Not established by this run:**\n\n");
            for claim in &finding.verification.unsupported_claims {
                out.push_str(&format!("- {}\n", escape(claim)));
            }
            out.push('\n');
        }
        if !finding.evidence.replay.is_empty() {
            out.push_str("**Replay evidence:**\n\n");
            for exchange in &finding.evidence.replay {
                out.push_str(&format!(
                    "#### {} {} \n\n```json\n{}\n```\n\n```json\n{}\n```\n\n",
                    exchange.step,
                    escape(&exchange.label),
                    serde_json::to_string_pretty(&exchange.request).unwrap_or_default(),
                    serde_json::to_string_pretty(&exchange.response).unwrap_or_default()
                ));
            }
        }
    }
    out
}

fn push_field(out: &mut String, label: &str, value: Option<&Value>) {
    if let Some(value) = value {
        out.push_str(&format!(
            "**{}:** {}\n\n",
            label,
            escape(
                &value
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| value.to_string())
            )
        ));
    }
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('`', "\\`")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn render_sarif(report: &Value, findings: &[Finding]) -> Value {
    let rules: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "id": finding.id,
                "name": finding.title,
                "shortDescription": { "text": finding.title },
                "fullDescription": { "text": finding.claim },
                "properties": {
                    "stage": finding.stage,
                    "category": finding.category,
                    "verification": finding.verification.status
                }
            })
        })
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .enumerate()
        .map(|(index, finding)| {
            json!({
                "ruleId": finding.id,
                "ruleIndex": index,
                "kind": if finding.stage == FindingStage::Verified { "fail" } else { "review" },
                "level": if finding.stage == FindingStage::Verified { "warning" } else { "note" },
                "message": { "text": finding.claim },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": finding.target }
                    }
                }],
                "properties": {
                    "stage": finding.stage,
                    "confidence": finding.confidence,
                    "evidence": finding.evidence,
                    "verification": finding.verification,
                    "claimPolicy": "No unsupported vulnerability or impact claim is asserted."
                }
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Red Dokebi",
                    "informationUri": "https://dokebi.org",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "properties": {
                    "executionProfile": report.get("execution_profile"),
                    "claimPolicy": "Candidate findings are not verified vulnerability claims.",
                    "exitCode": report.get("exit_code"),
                    "exitStatus": report.get("exit_status"),
                    "findingGates": report.get("finding_gates")
                }
            }],
            "results": results
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn writes_json_sarif_and_markdown() {
        let directory = tempfile::tempdir().unwrap();
        let report = json!({
            "target": "https://example.test",
            "scenario": {"title": "Headers"},
            "execution_profile": "observation"
        });
        let finding = Finding {
            id: "candidate-headers".into(),
            title: "Headers require review".into(),
            claim: "No vulnerability is established.".into(),
            stage: FindingStage::Candidate,
            severity: "info".into(),
            confidence: "low".into(),
            category: "web".into(),
            cwe: vec![],
            target: "https://example.test".into(),
            evidence: crate::evidence::FindingEvidence {
                tool: "safe-http-probe".into(),
                kind: "safe-observation".into(),
                observed: "HTTP 200".into(),
                raw_excerpt: "{}".into(),
                replay: vec![],
            },
            verification: crate::evidence::FindingVerification {
                status: "not-verified".into(),
                criterion: "Independent replay required".into(),
                expected_status_matched: None,
                expected_body_matched: None,
                state_change_observed: None,
                unsupported_claims: vec!["Exploitability".into()],
            },
            reproduction: vec![],
            remediation: "Review".into(),
            references: vec![],
            module: "test".into(),
        };
        let paths = write(directory.path(), &report, &[finding]).await.unwrap();
        assert_eq!(paths.len(), 3);
        assert!(directory.path().join("report.json").exists());
        assert!(directory.path().join("report.md").exists());
        let sarif: Value = serde_json::from_slice(
            &tokio::fs::read(directory.path().join("findings.sarif"))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sarif["version"], "2.1.0");
    }

    #[test]
    fn sarif_labels_candidates_as_review_not_verified_failures() {
        let finding = Finding {
            id: "candidate-1".into(),
            title: "Evidence requires review".into(),
            claim: "No vulnerability is established.".into(),
            stage: FindingStage::Candidate,
            severity: "info".into(),
            confidence: "low".into(),
            category: "web".into(),
            cwe: vec![],
            target: "https://example.test".into(),
            evidence: crate::evidence::FindingEvidence {
                tool: "test".into(),
                kind: "safe-observation".into(),
                observed: "HTTP 200".into(),
                raw_excerpt: "{}".into(),
                replay: vec![],
            },
            verification: crate::evidence::FindingVerification {
                status: "not-verified".into(),
                criterion: "Independent replay required".into(),
                expected_status_matched: None,
                expected_body_matched: None,
                state_change_observed: None,
                unsupported_claims: vec!["Exploitability".into()],
            },
            reproduction: vec![],
            remediation: "Review the target".into(),
            references: vec![],
            module: "test".into(),
        };
        let sarif = render_sarif(&json!({"execution_profile":"observation"}), &[finding]);
        let result = &sarif["runs"][0]["results"][0];
        assert_eq!(result["kind"], "review");
        assert_eq!(result["level"], "note");
        assert!(
            result["properties"]["claimPolicy"]
                .as_str()
                .unwrap()
                .contains("unsupported")
        );
    }

    #[test]
    fn sarif_carries_ci_exit_status() {
        let sarif = render_sarif(
            &json!({
                "execution_profile":"intrusive-lab",
                "exit_code":1,
                "exit_status":"findings",
                "finding_gates":{"minimum_severity":"high"}
            }),
            &[],
        );
        let invocation = &sarif["runs"][0]["invocations"][0];
        assert_eq!(invocation["properties"]["exitCode"], 1);
        assert_eq!(invocation["properties"]["exitStatus"], "findings");
        assert_eq!(
            invocation["properties"]["findingGates"]["minimum_severity"],
            "high"
        );
    }
}
