use crate::protocol::ExecutionProfile;
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunCheckpoint {
    pub schema_version: u32,
    pub run_id: String,
    pub status: String,
    pub phase: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_id: Option<String>,
    #[serde(default)]
    pub execution_profile: Option<ExecutionProfile>,
    pub started_at_unix_ms: u128,
    pub updated_at_unix_ms: u128,
    pub resumable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResumeMetadata {
    pub run_id: String,
    pub checkpoint_path: String,
    pub phase: String,
    pub resumed: bool,
    pub resumable: bool,
}

pub fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

pub fn generated_run_id() -> String {
    format!("run-{}-{}", now_unix_ms(), std::process::id())
}

pub fn checkpoint_path(dir: &Path, run_id: &str) -> anyhow::Result<PathBuf> {
    let safe = run_id
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'));
    if !safe || run_id.is_empty() {
        bail!("run_id must contain only ASCII letters, numbers, '-' or '_'");
    }
    Ok(dir.join(format!("checkpoint-{run_id}.json")))
}

pub async fn save(path: &Path, checkpoint: &RunCheckpoint) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("checkpoint path has no parent"))?;
    tokio::fs::create_dir_all(parent).await?;
    let temporary = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(checkpoint)?;
    tokio::fs::write(&temporary, bytes)
        .await
        .with_context(|| format!("cannot write checkpoint {}", temporary.display()))?;
    if let Err(error) = tokio::fs::rename(&temporary, path).await {
        let _ = tokio::fs::remove_file(path).await;
        tokio::fs::rename(&temporary, path)
            .await
            .with_context(|| format!("cannot replace checkpoint {}: {error}", path.display()))?;
    }
    Ok(())
}

pub async fn load(path: &Path) -> anyhow::Result<RunCheckpoint> {
    let bytes = tokio::fs::read(path)
        .await
        .with_context(|| format!("cannot read checkpoint {}", path.display()))?;
    let checkpoint: RunCheckpoint = serde_json::from_slice(&bytes)
        .with_context(|| format!("checkpoint is invalid: {}", path.display()))?;
    if checkpoint.schema_version != SCHEMA_VERSION {
        bail!(
            "unsupported checkpoint schema {} (expected {})",
            checkpoint.schema_version,
            SCHEMA_VERSION
        );
    }
    Ok(checkpoint)
}

pub fn metadata(path: &Path, checkpoint: &RunCheckpoint, resumed: bool) -> Value {
    json!(ResumeMetadata {
        run_id: checkpoint.run_id.clone(),
        checkpoint_path: path.to_string_lossy().into_owned(),
        phase: checkpoint.phase.clone(),
        resumed,
        resumable: checkpoint.resumable,
    })
}

pub async fn history(
    dir: &Path,
    run_id: Option<&str>,
    limit: usize,
    resumable_only: bool,
) -> anyhow::Result<Vec<Value>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = tokio::fs::read_dir(dir).await?;
    let mut checkpoints = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        if !name.starts_with("checkpoint-") || !name.ends_with(".json") {
            continue;
        }
        let checkpoint = match load(&path).await {
            Ok(value) => value,
            Err(_) => continue,
        };
        if run_id.is_some_and(|id| checkpoint.run_id != id) {
            continue;
        }
        if resumable_only && !checkpoint.resumable {
            continue;
        }
        checkpoints.push((checkpoint, path));
    }
    checkpoints.sort_by_key(|(checkpoint, _)| std::cmp::Reverse(checkpoint.updated_at_unix_ms));
    Ok(checkpoints
        .into_iter()
        .take(limit.max(1))
        .map(|(checkpoint, path)| {
            let verified_count = checkpoint
                .result
                .as_ref()
                .and_then(|result| result.get("verified_finding_count"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            json!({
                "run_id": checkpoint.run_id,
                "status": checkpoint.status,
                "phase": checkpoint.phase,
                "target": checkpoint.target,
                "scenario_id": checkpoint.scenario_id,
                "execution_profile": checkpoint.execution_profile,
                "started_at_unix_ms": checkpoint.started_at_unix_ms,
                "updated_at_unix_ms": checkpoint.updated_at_unix_ms,
                "resumable": checkpoint.resumable,
                "verified_finding_count": verified_count,
                "checkpoint_path": path.to_string_lossy()
            })
        })
        .collect())
}

pub async fn resolve_selection(dir: &Path, selection: &str) -> anyhow::Result<PathBuf> {
    let direct = Path::new(selection);
    if direct.is_file() {
        return Ok(direct.to_path_buf());
    }
    if selection == "latest" {
        let entries = history(dir, None, 1, true).await?;
        let path = entries
            .first()
            .and_then(|entry| entry.get("checkpoint_path"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("no resumable checkpoint found in {}", dir.display()))?;
        return Ok(PathBuf::from(path));
    }
    let path = checkpoint_path(dir, selection)?;
    if path.is_file() {
        Ok(path)
    } else {
        bail!("checkpoint selection not found: {selection}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn checkpoints_round_trip_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = checkpoint_path(dir.path(), "run-test").unwrap();
        let checkpoint = RunCheckpoint {
            schema_version: SCHEMA_VERSION,
            run_id: "run-test".into(),
            status: "running".into(),
            phase: "evidence-collected".into(),
            target: "https://example.test".into(),
            scenario_id: Some("A05-001".into()),
            execution_profile: Some(ExecutionProfile::Observation),
            started_at_unix_ms: 1,
            updated_at_unix_ms: 2,
            resumable: true,
            result: None,
        };
        save(&path, &checkpoint).await.unwrap();
        let loaded = load(&path).await.unwrap();
        assert_eq!(loaded.phase, "evidence-collected");
        assert!(loaded.resumable);
        assert!(!path.with_extension("json.tmp").exists());
    }

    #[test]
    fn rejects_unsafe_run_ids() {
        assert!(checkpoint_path(Path::new("reports"), "../bad").is_err());
    }

    #[tokio::test]
    async fn history_selects_latest_resumable_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = checkpoint_path(dir.path(), "run-latest").unwrap();
        save(
            &path,
            &RunCheckpoint {
                schema_version: SCHEMA_VERSION,
                run_id: "run-latest".into(),
                status: "running".into(),
                phase: "evidence-collected".into(),
                target: "https://example.test".into(),
                scenario_id: Some("A05-001".into()),
                execution_profile: Some(ExecutionProfile::Observation),
                started_at_unix_ms: 1,
                updated_at_unix_ms: 2,
                resumable: true,
                result: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(resolve_selection(dir.path(), "latest").await.unwrap(), path);
        assert_eq!(history(dir.path(), None, 10, true).await.unwrap().len(), 1);
    }
}
