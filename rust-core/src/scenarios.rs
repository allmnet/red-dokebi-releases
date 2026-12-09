use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SAFE_CHECKS: [&str; 7] = [
    "scope",
    "reachability",
    "headers",
    "tls",
    "cookie_flags",
    "security_txt",
    "robots",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioFile {
    #[serde(default, rename = "scenario", alias = "scenarios")]
    pub scenarios: Vec<Scenario>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scenario {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub why_it_matters: Option<String>,
    #[serde(default)]
    pub look_for: Vec<String>,
    #[serde(default)]
    pub interpretation: Option<String>,
    #[serde(default)]
    pub false_positives: Vec<String>,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub category: Option<String>,
    pub check: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "yes")]
    pub non_destructive: bool,
}

fn yes() -> bool {
    true
}

impl Scenario {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.id.trim().is_empty() || self.title.trim().is_empty() {
            anyhow::bail!("scenario id and title are required");
        }
        if !self.non_destructive {
            anyhow::bail!(
                "scenario {} is rejected because it is not non-destructive",
                self.id
            );
        }
        if !SAFE_CHECKS.contains(&self.check.as_str()) {
            anyhow::bail!(
                "scenario {} requests unsupported check '{}'",
                self.id,
                self.check
            );
        }
        Ok(())
    }

    pub fn brief(&self) -> String {
        let summary = self.summary.as_deref().unwrap_or("No summary supplied.");
        format!(
            "Scenario {}: {}. {} Check: {}. Rules: GET only; in-scope only; no payload, mutation, brute force, exfiltration, or claim without evidence.",
            self.id, self.title, summary, self.check
        )
    }
}

pub fn load(path: Option<&str>) -> anyhow::Result<Vec<Scenario>> {
    let path = path
        .map(PathBuf::from)
        .or_else(discover)
        .ok_or_else(|| anyhow::anyhow!("scenario file not found"))?;
    let extension = path
        .extension()
        .and_then(|v| v.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let text = std::fs::read_to_string(&path)?;
    let scenarios = match extension.as_str() {
        "xml" => quick_xml::de::from_str::<ScenarioFile>(&text)?.scenarios,
        "json" => match serde_json::from_str::<ScenarioFile>(&text) {
            Ok(file) => file.scenarios,
            Err(_) => serde_json::from_str::<Vec<Scenario>>(&text)?,
        },
        _ => anyhow::bail!("unsupported scenario format; use XML or JSON"),
    };
    if scenarios.is_empty() {
        anyhow::bail!("scenario file contains no scenarios: {}", path.display());
    }
    for scenario in &scenarios {
        scenario.validate()?;
    }
    Ok(scenarios)
}

fn discover() -> Option<PathBuf> {
    [Path::new("scenarios.xml"), Path::new("../scenarios.xml")]
        .into_iter()
        .find(|path| path.exists())
        .map(Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_mutating_scenarios() {
        let scenario = Scenario {
            id: "x".into(),
            title: "x".into(),
            summary: None,
            description: None,
            why_it_matters: None,
            look_for: vec![],
            interpretation: None,
            false_positives: vec![],
            remediation: None,
            keywords: vec![],
            category: None,
            check: "headers".into(),
            enabled: true,
            notes: None,
            tags: vec![],
            non_destructive: false,
        };
        assert!(scenario.validate().is_err());
    }
}
