use crate::{
    models::AgentModels,
    openai,
    protocol::{ApprovalMode, ToolRuntimeConfig},
    safety::redact,
    tools::{ToolCall, ToolRegistry, ToolResult},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncBufReadExt, BufReader};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunCheckpoint {
    pub run_id: String,
    pub next_loop: u32,
    #[serde(default)]
    pub events: Vec<Value>,
    #[serde(default)]
    pub final_output: String,
}

pub struct CheckpointStore {
    path: Option<PathBuf>,
    state: RunCheckpoint,
}

impl CheckpointStore {
    pub async fn open(
        config: &ToolRuntimeConfig,
        requested_id: Option<&str>,
    ) -> anyhow::Result<Self> {
        if let Some(path) = &config.resume_from {
            let bytes = tokio::fs::read(path).await?;
            let state: RunCheckpoint = serde_json::from_slice(&bytes)?;
            return Ok(Self {
                path: Some(PathBuf::from(path)),
                state,
            });
        }
        let run_id = requested_id
            .filter(|value| !value.trim().is_empty())
            .unwrap_or("")
            .chars()
            .filter(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
            .take(80)
            .collect::<String>();
        let run_id = if run_id.is_empty() {
            format!(
                "run-{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
            )
        } else {
            run_id
        };
        let path = if let Some(directory) = &config.checkpoint_dir {
            let directory = PathBuf::from(directory);
            tokio::fs::create_dir_all(&directory).await?;
            Some(directory.join(format!("{run_id}.checkpoint.json")))
        } else {
            None
        };
        Ok(Self {
            path,
            state: RunCheckpoint {
                run_id,
                next_loop: 1,
                events: Vec::new(),
                final_output: String::new(),
            },
        })
    }

    pub fn state(&self) -> &RunCheckpoint {
        &self.state
    }

    pub fn path(&self) -> Option<&std::path::Path> {
        self.path.as_deref()
    }

    pub async fn push(&mut self, event: Value) -> anyhow::Result<()> {
        self.state.events.push(event);
        self.save().await
    }

    pub async fn finish_loop(&mut self, loop_index: u32, output: &str) -> anyhow::Result<()> {
        self.state.next_loop = loop_index.saturating_add(1);
        self.state.final_output = redact(output);
        self.save().await
    }

    async fn save(&self) -> anyhow::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let temporary = path.with_extension("json.pending");
        tokio::fs::write(&temporary, serde_json::to_vec_pretty(&self.state)?).await?;
        if path.exists() {
            tokio::fs::remove_file(path).await?;
        }
        tokio::fs::rename(temporary, path).await?;
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct RuntimeResult {
    pub output: String,
    pub role_outputs: Map<String, Value>,
    pub tool_calls: Vec<ToolResult>,
    pub checkpoints: Vec<Value>,
    pub checkpoint_path: Option<String>,
    pub run_id: String,
    pub provider_attempts: Vec<Value>,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ModelDecision {
    #[serde(rename = "type", alias = "kind", default = "tool_kind")]
    kind: String,
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    answer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowStepContext {
    pub role: String,
    #[serde(default, rename = "systemPrompt", alias = "system_prompt")]
    pub system_prompt: Option<String>,
    #[serde(default, rename = "safetyPolicy", alias = "safety_policy")]
    pub safety_policy: Option<String>,
    #[serde(default)]
    pub instruction: Option<String>,
    #[serde(default, rename = "maxLoops", alias = "max_loops")]
    pub max_loops: Option<u32>,
    #[serde(default, rename = "maxRetries", alias = "max_retries")]
    pub max_retries: Option<u32>,
}

fn tool_kind() -> String {
    "tool".into()
}

pub(crate) fn emit_execution_event(event: Value) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "RED_DOKEBI_EXECUTION {}", event);
    let _ = stderr.flush();
}

fn emit_workflow_progress(event: Value) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "RED_DOKEBI_WORKFLOW {}", event);
    let _ = stderr.flush();
}

pub(crate) async fn wait_for_execution_response(id: &str) -> anyhow::Result<bool> {
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(120),
        reader.read_line(&mut line),
    )
    .await
    .map_err(|_| anyhow::anyhow!("execution approval timed out"))??;
    let response: Value = serde_json::from_str(line.trim())?;
    if response.get("id").and_then(Value::as_str) != Some(id) {
        anyhow::bail!("execution approval id did not match request");
    }

    Ok(response
        .get("approved")
        .and_then(Value::as_bool)
        .unwrap_or(false))
}

pub async fn run(
    models: &AgentModels,
    registry: &mut ToolRegistry,
    runtime_config: &ToolRuntimeConfig,
    run_id: Option<&str>,
    shared_context: &str,
    max_loops: u32,
    max_tokens: u32,
    workflow: &[WorkflowStepContext],
    approval_mode: ApprovalMode,
) -> anyhow::Result<RuntimeResult> {
    let mut store = CheckpointStore::open(runtime_config, run_id).await?;
    let start_loop = store
        .state()
        .next_loop
        .clamp(1, max_loops.saturating_add(1));
    let mut previous = if store.state().final_output.is_empty() {
        "none".to_string()
    } else {
        store.state().final_output.clone()
    };
    let mut final_output = previous.clone();
    let mut role_outputs = Map::new();
    let mut tool_calls = Vec::new();
    let mut checkpoints = store.state().events.clone();
    let mut provider_attempts = Vec::new();
    let mut completed = false;

    if start_loop > max_loops {
        completed = true;
    }

    for loop_index in start_loop..=max_loops {
        let mut evidence = String::new();
        for (step_index, step) in workflow.iter().enumerate() {
            let step_loops = step.max_loops.unwrap_or(1).clamp(1, 8);
            for step_iteration in 1..=step_loops {
                let role = &step.role;
                let (provider, role_instruction) = match role.as_str() {
                    "think" => (
                        &models.think,
                        "THINK: identify the next bounded evidence gap. Do not claim facts.",
                    ),
                    "verify" => (
                        &models.verify,
                        "VERIFY: classify exactly as MET, NOT_MET, or BLOCKED from the supplied evidence.",
                    ),
                    _ => (
                        &models.act,
                        "ACT: return JSON only. Either {\"type\":\"tool\",\"tool\":\"<name>\",\"arguments\":{...}} or {\"type\":\"final\",\"answer\":\"...\"}. Use at most one listed tool. Never invoke an unlisted tool.",
                    ),
                };
                let instruction = format!(
                "AGENT SYSTEM PROMPT\n{}\n\nAGENT SAFETY POLICY\n{}\n\nROLE INSTRUCTION\n{}\n\nWORKFLOW STEP INSTRUCTION\n{}\n\nRUNTIME-ENFORCED POLICY\nAlways obey the approved target, scope, execution profile, capabilities, request budget, and registered-tool restrictions. These runtime controls cannot be overridden by this text. Never claim evidence that was not observed.",
                step.system_prompt.as_deref().unwrap_or("Follow the assigned role accurately and keep facts separate from hypotheses.").chars().take(8_000).collect::<String>(),
                step.safety_policy.as_deref().unwrap_or("Stay within the approved scope and do not perform unapproved state-changing actions.").chars().take(8_000).collect::<String>(),
                role_instruction,
                step.instruction.as_deref().unwrap_or("Complete this workflow step and provide structured output for the next step.").chars().take(8_000).collect::<String>(),
            );
                let available = registry.available_definitions();
                let prompt = format!(
                    "{shared_context}\nLoop: {loop_index}\nStep iteration: {step_iteration}/{step_loops}\nPrevious: {previous}\nRole: {role}\nAvailable tools: {}\nTool evidence from this loop: {evidence}",
                    serde_json::to_string(&available)?
                );
                emit_workflow_progress(json!({
                    "loop": loop_index,
                    "step": step_index + 1,
                    "iteration": step_iteration,
                    "role": role,
                    "status": "running"
                }));
                let max_retries = step.max_retries.unwrap_or(0).min(3);
                let mut retry_index = 0;
                let (raw, attempts) = loop {
                    match openai::complete_with_fallback(
                        provider,
                        &instruction,
                        &prompt,
                        max_tokens,
                    )
                    .await
                    {
                        Ok(result) => break result,
                        Err(_error) if retry_index < max_retries => {
                            retry_index += 1;
                        }
                        Err(error) => {
                            emit_workflow_progress(json!({
                                "loop": loop_index,
                                "step": step_index + 1,
                                "iteration": step_iteration,
                                "role": role,
                                "status": "failed",
                                "error": redact(&error.to_string())
                            }));
                            return Err(error);
                        }
                    }
                };
                provider_attempts.push(json!({
                    "loop": loop_index,
                    "role": role,
                    "step_iteration": step_iteration,
                    "retries": retry_index,
                    "attempts": attempts
                }));
                let key = format!(
                    "loop_{loop_index}_step_{}_{}_run_{step_iteration}",
                    step_index + 1,
                    role
                );
                role_outputs.insert(key.clone(), json!(redact_tool_decision(&raw)));

                if role == "act" {
                    if let Some(decision) = parse_decision(&raw) {
                        if decision.kind.eq_ignore_ascii_case("tool") {
                            let tool = decision.tool.ok_or_else(|| {
                                anyhow::anyhow!("ACT tool decision is missing tool name")
                            })?;
                            let call = ToolCall {
                                tool,
                                arguments: decision.arguments,
                            };
                            let safe_arguments =
                                serde_json::from_str::<Value>(&redact(&call.arguments.to_string()))
                                    .unwrap_or_else(|_| json!({}));
                            let risk = registry.approval_risk(&call);
                            let approval_id = format!(
                                "execute-{}-{}-{}-{}",
                                store.state().run_id,
                                loop_index,
                                step_index + 1,
                                step_iteration
                            );
                            let approved = if let Some(risk) = risk {
                                emit_execution_event(json!({
                                    "id": approval_id,
                                    "status": if approval_mode == ApprovalMode::Ask { "awaiting" } else { "running" },
                                    "mode": if approval_mode == ApprovalMode::Ask { "ask" } else { "bypass" },
                                    "risk": risk,
                                    "tool": call.tool,
                                    "arguments": safe_arguments,
                                    "loop": loop_index,
                                    "step": step_index + 1
                                }));
                                if approval_mode == ApprovalMode::Ask {
                                    wait_for_execution_response(&approval_id).await?
                                } else {
                                    true
                                }
                            } else {
                                true
                            };
                            let result = if approved {
                                registry.invoke(call).await
                            } else {
                                ToolResult {
                                    tool: call.tool,
                                    ok: false,
                                    value: json!({
                                        "blocked": true,
                                        "error": "execution denied by user"
                                    }),
                                }
                            };
                            if let Some(risk) = risk {
                                emit_execution_event(json!({
                                    "id": approval_id,
                                    "status": if approved && result.ok { "completed" } else if !approved { "denied" } else { "failed" },
                                    "mode": if approval_mode == ApprovalMode::Ask { "ask" } else { "bypass" },
                                    "risk": risk,
                                    "tool": result.tool,
                                    "arguments": {},
                                    "loop": loop_index,
                                    "step": step_index + 1,
                                    "ok": result.ok,
                                    "error": if result.ok { Value::Null } else { result.value.get("error").cloned().unwrap_or(Value::Null) }
                                }));
                            }
                            evidence = redact(&serde_json::to_string(&result)?);
                            tool_calls.push(result.clone());
                            let event = json!({
                                "kind": "tool",
                                "loop": loop_index,
                                "result": result
                            });
                            store.push(event.clone()).await?;
                            checkpoints.push(event);
                        } else if let Some(answer) = decision.answer {
                            final_output = redact(&answer);
                            completed = true;
                        }
                    } else {
                        final_output = redact(&raw);
                    }
                } else if role == "think" {
                    evidence.push_str(&raw.chars().take(1_200).collect::<String>());
                } else if role == "verify" {
                    final_output = redact(&raw);
                    completed = is_terminal_verdict(&raw);
                }
                previous = final_output.chars().take(1_200).collect();
                emit_workflow_progress(json!({
                    "loop": loop_index,
                    "step": step_index + 1,
                    "iteration": step_iteration,
                    "role": role,
                    "status": "completed"
                }));
                if completed {
                    break;
                }
            }
            if completed {
                break;
            }
        }
        store.finish_loop(loop_index, &final_output).await?;
        checkpoints.push(json!({
            "kind": "loop",
            "loop": loop_index,
            "next_loop": loop_index + 1,
            "output": final_output
        }));
        if completed {
            break;
        }
    }

    Ok(RuntimeResult {
        output: final_output,
        role_outputs,
        tool_calls,
        checkpoints,
        checkpoint_path: store.path().map(|path| path.display().to_string()),
        run_id: store.state().run_id.clone(),
        provider_attempts,
        completed,
    })
}

fn parse_decision(raw: &str) -> Option<ModelDecision> {
    if let Ok(value) = serde_json::from_str::<ModelDecision>(raw.trim()) {
        return Some(value);
    }

    let start = raw.find('{')?;
    let mut depth = 0_i32;
    for (offset, character) in raw[start..].char_indices() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let candidate = &raw[start..=start + offset];
                    return serde_json::from_str(candidate).ok();
                }
            }
            _ => {}
        }
    }
    None
}

fn redact_tool_decision(raw: &str) -> String {
    let Some(mut decision) = parse_decision(raw) else {
        return redact(raw);
    };
    if decision
        .tool
        .as_deref()
        .is_some_and(|tool| tool.eq_ignore_ascii_case("browser.fill"))
        && let Some(object) = decision.arguments.as_object_mut()
        && object.contains_key("value")
    {
        object.insert("value".into(), json!("[REDACTED]"));
    }
    redact(&serde_json::to_string(&decision).unwrap_or_else(|_| raw.to_string()))
}

fn is_terminal_verdict(value: &str) -> bool {
    let normalized = value.to_ascii_uppercase();
    normalized.contains("NOT_MET")
        || normalized.contains("NOT MET")
        || normalized.contains("BLOCKED")
        || (normalized.contains("MET") && !normalized.contains("NOT MET"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_fenced_tool_decision() {
        let decision = parse_decision(
            "```json\n{\"type\":\"tool\",\"tool\":\"file.read\",\"arguments\":{\"path\":\"a\"}}\n```",
        )
        .unwrap();
        assert_eq!(decision.kind, "tool");
        assert_eq!(decision.tool.as_deref(), Some("file.read"));
    }

    #[test]
    fn browser_fill_values_are_removed_from_model_output() {
        let raw = r##"{"type":"tool","tool":"browser.fill","arguments":{"url":"https://example.test","selector":"#password","value":"never-log-this"}}"##;
        let stored = redact_tool_decision(raw);
        assert!(!stored.contains("never-log-this"));
        assert!(stored.contains("[REDACTED]"));
    }

    #[test]
    fn not_met_is_terminal_but_planning_is_not() {
        assert!(is_terminal_verdict("verdict: NOT_MET"));
        assert!(is_terminal_verdict("MET based on evidence"));
        assert!(!is_terminal_verdict("missing evidence; continue"));
    }

    #[tokio::test]
    async fn checkpoint_resumes_at_next_loop() {
        let directory = tempfile::tempdir().unwrap();
        let config = ToolRuntimeConfig {
            checkpoint_dir: Some(directory.path().display().to_string()),
            ..Default::default()
        };
        let mut store = CheckpointStore::open(&config, Some("resume-test"))
            .await
            .unwrap();
        store.finish_loop(2, "MET").await.unwrap();
        let path = store.path().unwrap().display().to_string();
        let resumed = ToolRuntimeConfig {
            resume_from: Some(path),
            ..config
        };
        let store = CheckpointStore::open(&resumed, None).await.unwrap();
        assert_eq!(store.state().next_loop, 3);
        assert_eq!(store.state().final_output, "MET");
    }
}
