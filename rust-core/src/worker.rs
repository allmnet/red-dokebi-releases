use crate::{
    browser, checkpoint, evidence,
    gates::FindingGates,
    hf, lab,
    llama::ModelRuntime,
    local_target,
    models::ModelRef,
    probe,
    protocol::{ExecutionProfile, WorkerRequest, WorkerResponse},
    reports, runtime, safety, scenarios, tools,
};
use serde_json::json;

pub async fn execute(request: WorkerRequest) -> WorkerResponse {
    match request {
        WorkerRequest::Scenarios { id, scenarios_file } => {
            match scenarios::load(scenarios_file.as_deref()) {
                Ok(list) => WorkerResponse::success(id)
                    .field("count", list.len())
                    .field("scenarios", list),
                Err(error) => WorkerResponse::failure(id, "scenarios", error.to_string()),
            }
        }
        WorkerRequest::Check {
            id,
            target,
            authorization,
            execution_profile,
        } => match safety::preflight(&target, &authorization, execution_profile) {
            Ok(_) => WorkerResponse::success(id)
                .field("message", "authorized in-scope non-destructive target")
                .field("execution_profile", execution_profile)
                .field("capabilities", authorization.capabilities),
            Err(error) => WorkerResponse::failure(id, "safety_blocked", error.to_string()),
        },
        WorkerRequest::History {
            id,
            checkpoint_dir,
            run_id,
            limit,
            resumable_only,
        } => {
            let directory = checkpoint_dir.unwrap_or_else(|| "reports".into());
            match checkpoint::history(
                std::path::Path::new(&directory),
                run_id.as_deref(),
                limit.unwrap_or(50).min(500),
                resumable_only,
            )
            .await
            {
                Ok(runs) => WorkerResponse::success(id)
                    .field("count", runs.len())
                    .field("checkpoint_dir", directory)
                    .field("runs", runs),
                Err(error) => WorkerResponse::failure(id, "history", error.to_string()),
            }
        }
        WorkerRequest::ModelInfo {
            id,
            reference,
            revision,
            download,
            download_dir,
            token_env,
            token,
        } => {
            let result = (|| -> anyhow::Result<_> {
                let model = ModelRef::parse(&reference, &revision)?;
                let secret = token
                    .or_else(|| token_env.and_then(|name| std::env::var(name).ok()))
                    .or_else(|| std::env::var("HF_TOKEN").ok());
                Ok((model, secret))
            })();
            match result {
                Ok((model, secret)) => match hf::info(
                    model,
                    download,
                    download_dir.as_deref().map(std::path::Path::new),
                    secret,
                )
                .await
                {
                    Ok(info) => WorkerResponse::success(id)
                        .field("model", info.clone())
                        .field("is_gguf", info.is_gguf)
                        .field("size_bytes", info.size_bytes.unwrap_or(0))
                        .field("path", info.path),
                    Err(error) => WorkerResponse::failure(id, "model", error.to_string()),
                },
                Err(error) => WorkerResponse::failure(id, "model", error.to_string()),
            }
        }
        WorkerRequest::Browser { id, request } => {
            match browser::execute(id.as_deref(), &request).await {
                Ok(value) => {
                    let mut response = WorkerResponse::success(id);
                    if let Some(object) = value.as_object() {
                        for (key, value) in object {
                            if !matches!(key.as_str(), "id" | "ok" | "kind" | "error") {
                                response.data.insert(key.clone(), value.clone());
                            }
                        }
                    }
                    response
                }
                Err(error) => WorkerResponse::failure(id, "browser", error.to_string()),
            }
        }
        WorkerRequest::Scan {
            id,
            target,
            target_category,
            authorization,
            execution_profile,
            scenario_id,
            scenarios_file,
            models,
            agents,
            lab_authorized,
            isolated_lab,
            capabilities,
            poc,
            context,
            max_tokens,
            max_loops,
            approval_mode,
            entry_mode,
            goal,
            language,
            report_dir,
            run_id,
            checkpoint_dir,
            resume_from,
            runtime: runtime_config,
            rules_of_engagement,
            authorization_profiles_file,
            mcp_config_file,
            output_format,
            fail_on_severity,
            fail_on_confidence,
            fail_on_stage,
        } => {
            let mut authorization = authorization;
            if let Some(value) = lab_authorized {
                authorization.lab_authorized = value;
            }
            if let Some(value) = isolated_lab {
                authorization.isolated_lab = value;
            }
            if let Some(value) = capabilities {
                authorization.capabilities = value;
            }
            let resolved_profile = match crate::policy::load_authorization_profile(
                authorization_profiles_file.as_deref(),
                &target,
            )
            .await
            {
                Ok(profile) => profile,
                Err(error) => {
                    return WorkerResponse::failure(id, "authorization_profile", error.to_string());
                }
            };
            let (authorization, rules_of_engagement, authorization_profile_name) =
                if let Some(profile) = resolved_profile {
                    (
                        profile.authorization,
                        profile
                            .rules
                            .unwrap_or_else(crate::protocol::RulesOfEngagement::default),
                        Some(profile.name),
                    )
                } else {
                    (
                        authorization,
                        rules_of_engagement
                            .unwrap_or_else(crate::protocol::RulesOfEngagement::default),
                        None,
                    )
                };
            let env_models = if models.is_none() {
                match std::env::var("RED_DOKEBI_AGENTS_JSON") {
                    Ok(raw) => match serde_json::from_str::<crate::models::AgentModels>(&raw) {
                        Ok(parsed) => Some(parsed),
                        Err(error) => {
                            return WorkerResponse::failure(id, "agents_config", error.to_string());
                        }
                    },
                    Err(std::env::VarError::NotPresent) => None,
                    Err(error) => {
                        return WorkerResponse::failure(id, "agents_config", error.to_string());
                    }
                }
            } else {
                None
            };
            if agents.is_some() && models.is_none() && env_models.is_none() {
                return WorkerResponse::failure(
                    id,
                    "agents_config",
                    "ScanRequest agents are accepted as metadata, but runtime model secrets must be supplied in RED_DOKEBI_AGENTS_JSON",
                );
            }
            let runtime_config = runtime_config.unwrap_or_default();
            let checkpoint_dir = checkpoint_dir.or_else(|| runtime_config.checkpoint_dir.clone());
            let resume_from = resume_from.or_else(|| runtime_config.resume_from.clone());
            let effective_models = models.as_ref().or(env_models.as_ref());
            let target_category = if target_category.trim().is_empty() {
                "web"
            } else {
                target_category.as_str()
            };
            let workflow_roles = std::env::var("RED_DOKEBI_WORKFLOW_JSON")
                .ok()
                .and_then(|raw| {
                    serde_json::from_str::<Vec<runtime::WorkflowStepContext>>(&raw).ok()
                })
                .map(|steps| {
                    steps
                        .into_iter()
                        .filter(|step| matches!(step.role.as_str(), "think" | "act" | "verify"))
                        .collect::<Vec<_>>()
                })
                .filter(|steps| !steps.is_empty())
                .unwrap_or_else(|| {
                    ["act", "think", "verify"]
                        .into_iter()
                        .map(|role| runtime::WorkflowStepContext {
                            role: role.into(),
                            system_prompt: None,
                            safety_policy: None,
                            instruction: None,
                            max_loops: None,
                            max_retries: None,
                        })
                        .collect()
                });
            let result = scan(
                &target,
                target_category,
                &authorization,
                execution_profile,
                scenario_id.as_deref(),
                scenarios_file.as_deref(),
                effective_models,
                poc.as_ref(),
                context.as_deref(),
                goal.as_deref(),
                language.as_deref().unwrap_or("ko"),
                max_loops.unwrap_or(1).clamp(1, 8),
                max_tokens.unwrap_or(384),
                &workflow_roles,
                approval_mode,
                entry_mode.as_deref().unwrap_or("recon"),
                report_dir.as_deref(),
                run_id.as_deref(),
                checkpoint_dir.as_deref(),
                resume_from.as_deref(),
                runtime_config,
                rules_of_engagement,
                authorization_profile_name.as_deref(),
                mcp_config_file.as_deref(),
                output_format.as_deref(),
                fail_on_severity.as_deref(),
                fail_on_confidence.as_deref(),
                fail_on_stage.as_deref(),
            )
            .await;
            match result {
                Ok(data) => {
                    let mut response = WorkerResponse::success(id);
                    for (key, value) in data {
                        response.data.insert(key, value);
                    }
                    response
                }
                Err(error) => WorkerResponse::failure(id, "scan", error.to_string()),
            }
        }
    }
}

async fn scan(
    target: &str,
    target_category: &str,
    authorization: &crate::protocol::Authorization,
    profile: ExecutionProfile,
    scenario_id: Option<&str>,
    scenarios_file: Option<&str>,
    models: Option<&crate::models::AgentModels>,
    poc: Option<&crate::protocol::PocRequest>,
    context: Option<&str>,
    goal: Option<&str>,
    language: &str,
    max_loops: u32,
    max_tokens: u32,
    workflow_roles: &[runtime::WorkflowStepContext],
    approval_mode: crate::protocol::ApprovalMode,
    entry_mode: &str,
    report_dir: Option<&str>,
    run_id: Option<&str>,
    checkpoint_dir: Option<&str>,
    resume_from: Option<&str>,
    runtime_config: crate::protocol::ToolRuntimeConfig,
    rules_of_engagement: crate::protocol::RulesOfEngagement,
    authorization_profile_name: Option<&str>,
    mcp_config_file: Option<&str>,
    output_format: Option<&str>,
    fail_on_severity: Option<&str>,
    fail_on_confidence: Option<&str>,
    fail_on_stage: Option<&str>,
) -> anyhow::Result<serde_json::Map<String, serde_json::Value>> {
    let output_format = match output_format.unwrap_or("json") {
        "json" => "json",
        "text" | "command" => "text",
        "sarif" => "sarif",
        other => anyhow::bail!("output format must be json, text, command, or sarif (got {other})"),
    };
    let gate_requested =
        fail_on_severity.is_some() || fail_on_confidence.is_some() || fail_on_stage.is_some();
    let finding_gates = FindingGates::parse(fail_on_severity, fail_on_confidence, fail_on_stage)?;
    if !matches!(language, "ko" | "en") {
        anyhow::bail!("language must be 'ko' or 'en'");
    }
    if goal.map(str::len).unwrap_or(0) > 4_000 {
        anyhow::bail!("goal exceeds 4000 bytes");
    }
    let guard = if matches!(target_category, "web" | "api") {
        Some(safety::preflight_with_rules(
            target,
            authorization,
            profile,
            rules_of_engagement.clone(),
        )?)
    } else {
        if !authorization.authorized {
            anyhow::bail!("explicit authorization is required for local/mobile targets");
        }
        None
    };
    let budget = crate::policy::RequestBudget::new(rules_of_engagement.clone())?;
    let mcp_config = crate::mcp::McpConfig::load(mcp_config_file).await?;
    if profile == ExecutionProfile::IntrusiveLab {
        safety::check_capabilities(authorization, profile, &["intrusive-lab".into()])?;
    }
    if poc.is_some() && profile != ExecutionProfile::IntrusiveLab {
        anyhow::bail!("PoC input is blocked outside the intrusive-lab execution profile");
    }
    let list = scenarios::load(scenarios_file)?;
    let scenario = if let Some(id) = scenario_id {
        list.iter()
            .find(|item| item.id == id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("scenario not found: {id}"))?
    } else {
        list.first()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no scenarios available"))?
    };
    if !scenario.enabled {
        anyhow::bail!("scenario disabled: {}", scenario.id);
    }

    let started_at = checkpoint::now_unix_ms();
    let run_id = run_id
        .map(str::to_string)
        .unwrap_or_else(checkpoint::generated_run_id);
    let checkpoint_directory = checkpoint_dir
        .map(std::path::PathBuf::from)
        .or_else(|| report_dir.map(std::path::PathBuf::from));
    let checkpoint_path = checkpoint_directory
        .as_deref()
        .map(|dir| checkpoint::checkpoint_path(dir, &run_id))
        .transpose()?;
    let selected_resume_path = if let Some(selection) = resume_from {
        let directory = checkpoint_directory
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new("reports"));
        Some(checkpoint::resolve_selection(directory, selection).await?)
    } else {
        None
    };
    let resumed_checkpoint = if let Some(path) = selected_resume_path.as_deref() {
        Some(checkpoint::load(path).await?)
    } else {
        None
    };
    if let Some(previous) = &resumed_checkpoint {
        if previous.target != target
            || previous.scenario_id.as_deref() != Some(&scenario.id)
            || previous.execution_profile != Some(profile)
            || !previous.resumable
        {
            anyhow::bail!(
                "resume checkpoint does not match this target/scenario or is not resumable"
            );
        }
        if previous.status == "completed" {
            if let Some(mut result) = previous.result.clone() {
                result.insert("run_id".into(), json!(previous.run_id));
                result.insert(
                    "resume".into(),
                    checkpoint::metadata(
                        selected_resume_path
                            .as_deref()
                            .unwrap_or_else(|| std::path::Path::new("")),
                        previous,
                        true,
                    ),
                );
                return Ok(result);
            }
        }
    }
    if let Some(path) = checkpoint_path.as_deref() {
        checkpoint::save(
            path,
            &checkpoint::RunCheckpoint {
                schema_version: checkpoint::SCHEMA_VERSION,
                run_id: run_id.clone(),
                status: "running".into(),
                phase: "started".into(),
                target: target.into(),
                scenario_id: Some(scenario.id.clone()),
                execution_profile: Some(profile),
                started_at_unix_ms: started_at,
                updated_at_unix_ms: started_at,
                resumable: true,
                result: None,
            },
        )
        .await?;
    }

    let observation = if let Some(guard) = &guard {
        serde_json::to_value(
            probe::safe_http_with_budget(target, &scenario.check, guard, &budget).await?,
        )?
    } else {
        serde_json::to_value(
            local_target::observe(target_category, target, &authorization.scope).await?,
        )?
    };
    let poc_evidence = if let Some(poc) = poc {
        let guard = guard
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("HTTP PoC requires a web or api target category"))?;
        let approval_id = format!("execute-{run_id}-poc");
        let safe_arguments = serde_json::from_str::<serde_json::Value>(&safety::redact(
            &serde_json::to_string(poc)?,
        ))
        .unwrap_or_else(|_| json!({}));
        runtime::emit_execution_event(json!({
            "id": approval_id,
            "status": if approval_mode == crate::protocol::ApprovalMode::Ask { "awaiting" } else { "running" },
            "mode": if approval_mode == crate::protocol::ApprovalMode::Ask { "ask" } else { "bypass" },
            "risk": "intrusive",
            "tool": "http.poc",
            "arguments": safe_arguments,
            "loop": 0,
            "step": 0
        }));
        let approved = approval_mode == crate::protocol::ApprovalMode::Bypass
            || runtime::wait_for_execution_response(&approval_id).await?;
        if approved {
            let evidence =
                lab::execute_poc_with_budget(target, authorization, profile, guard, poc, &budget)
                    .await?;
            runtime::emit_execution_event(json!({
                "id": approval_id,
                "status": "completed",
                "mode": if approval_mode == crate::protocol::ApprovalMode::Ask { "ask" } else { "bypass" },
                "risk": "intrusive",
                "tool": "http.poc",
                "arguments": {},
                "loop": 0,
                "step": 0,
                "ok": true
            }));
            Some(evidence)
        } else {
            runtime::emit_execution_event(json!({
                "id": approval_id,
                "status": "denied",
                "mode": "ask",
                "risk": "intrusive",
                "tool": "http.poc",
                "arguments": {},
                "loop": 0,
                "step": 0,
                "ok": false,
                "error": "execution denied by user"
            }));
            None
        }
    } else {
        None
    };
    if let Some(path) = checkpoint_path.as_deref() {
        checkpoint::save(
            path,
            &checkpoint::RunCheckpoint {
                schema_version: checkpoint::SCHEMA_VERSION,
                run_id: run_id.clone(),
                status: "running".into(),
                phase: "evidence-collected".into(),
                target: target.into(),
                scenario_id: Some(scenario.id.clone()),
                execution_profile: Some(profile),
                started_at_unix_ms: started_at,
                updated_at_unix_ms: checkpoint::now_unix_ms(),
                resumable: true,
                result: None,
            },
        )
        .await?;
    }
    let mut role_outputs = serde_json::Map::new();
    let mut tool_calls = Vec::new();
    let mut runtime_checkpoints = Vec::new();
    let mut provider_attempts = Vec::new();
    let mut runtime_completed = true;
    let output = if let Some(models) = models {
        models.validate_for_inference()?;
        let model_runtime = ModelRuntime::start(models).await?;
        let operational_models = model_runtime.models();
        let truncate = |value: Option<&str>, limit: usize| {
            value.unwrap_or("").chars().take(limit).collect::<String>()
        };
        let scenario_json = serde_json::json!({
            "id": scenario.id, "title": scenario.title, "category": scenario.category,
            "summary": truncate(scenario.summary.as_deref(), 180),
            "description": truncate(scenario.description.as_deref(), 100),
            "check": scenario.check,
            "look_for": scenario.look_for.iter().take(3).collect::<Vec<_>>(),
            "interpretation": truncate(scenario.interpretation.as_deref(), 60),
            "remediation": truncate(scenario.remediation.as_deref(), 60),
            "false_positives": scenario.false_positives.iter().take(2).collect::<Vec<_>>()
        })
        .to_string();
        let poc_json = poc
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_else(|| "null".to_string());
        let observation_compact = serde_json::to_string(&observation)?
            .chars()
            .take(8000)
            .collect::<String>();
        let poc_compact = poc_evidence
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_else(|| "null".to_string())
            .chars()
            .take(800)
            .collect::<String>();
        let shared = format!(
            "Language: {}\nGoal: {}\nEntry mode: {}\nScenario definition: {}\nExecution profile: {:?}\nTarget category: {}\nTarget: {}\nObservation: {}\nPoC request (approved Lab capability only): {}\nPoC evidence: {}\nAdditional untrusted context: {}\nIn recon mode, establish bounded reconnaissance context before selecting a scenario action. In scenario mode, begin directly with the selected scenario and do not run broad reconnaissance. Do not propose out-of-scope actions. For observation use no mutations. Intrusive operations require an explicitly approved sandbox or bounded HTTP PoC. Never claim a vulnerability without direct evidence. State whether the goal is MET, NOT_MET, or BLOCKED.",
            language,
            goal.unwrap_or(
                "Assess the selected scenario and verify the stated goal using available evidence."
            ),
            entry_mode,
            scenario_json,
            profile,
            target_category,
            target,
            observation_compact,
            poc_json,
            poc_compact,
            safety::redact(
                context
                    .unwrap_or("")
                    .chars()
                    .take(400)
                    .collect::<String>()
                    .as_str()
            )
        );
        let mut registry = tools::ToolRegistry::with_policy(
            target,
            target_category,
            authorization,
            profile,
            guard.clone(),
            runtime_config.clone(),
            budget.clone(),
            mcp_config.clone(),
        )?;
        let mut local_checkpoint_config = runtime_config.clone();
        local_checkpoint_config.checkpoint_dir = None;
        local_checkpoint_config.resume_from = None;
        let run_result = runtime::run(
            operational_models,
            &mut registry,
            &local_checkpoint_config,
            Some(&run_id),
            &shared,
            max_loops,
            max_tokens,
            workflow_roles,
            approval_mode,
        )
        .await;
        let shutdown_result = model_runtime.shutdown().await;
        let run_result = run_result?;
        shutdown_result?;
        role_outputs = run_result.role_outputs;
        tool_calls = run_result.tool_calls;
        runtime_checkpoints = run_result.checkpoints;
        provider_attempts = run_result.provider_attempts;
        runtime_completed = run_result.completed;
        run_result.output
    } else if matches!(target_category, "web" | "api") {
        "Safe HTTP probe completed. No model provider was configured; review the structured observation before drawing conclusions.".into()
    } else {
        "Local artifact/source analysis completed. No model provider was configured; review the structured observation before drawing conclusions.".into()
    };

    let findings = evidence::build_findings(
        target,
        &scenario,
        profile,
        &observation,
        poc_evidence.as_ref(),
    );
    let candidates: Vec<_> = findings
        .iter()
        .filter(|finding| finding.stage == evidence::FindingStage::Candidate)
        .cloned()
        .collect();
    let verified: Vec<_> = findings
        .iter()
        .filter(|finding| finding.stage == evidence::FindingStage::Verified)
        .cloned()
        .collect();
    let gated_findings = if gate_requested {
        finding_gates.failed_by(&findings)
    } else {
        Vec::new()
    };
    let exit_code = if gated_findings.is_empty() { 0 } else { 1 };
    let exit_status = if gated_findings.is_empty() {
        "passed"
    } else {
        "findings"
    };
    let report = json!({
        "schema_version": 1,
        "run_id": run_id,
        "target": target,
        "scenario": scenario,
        "execution_profile": profile,
        "observation": observation,
        "poc_evidence": poc_evidence,
        "analyst_output": output,
        "analyst_output_claim_status": "interpretive and not independently verified",
        "findings": findings,
        "candidate_finding_count": candidates.len(),
        "verified_finding_count": verified.len(),
        "exit_code": exit_code,
        "exit_status": exit_status,
        "finding_gates": if gate_requested { Some(json!(finding_gates)) } else { None },
        "gated_finding_count": gated_findings.len(),
        "claim_policy": "Candidate findings are not verified vulnerability claims; verified stages assert only the directly observed replay criterion."
    });
    let mut report_files = serde_json::Map::new();
    if let Some(dir) = report_dir {
        let dir = std::path::Path::new(dir);
        report_files = reports::write(dir, &report, &findings).await?;
    }

    let mut data = serde_json::Map::new();
    data.insert(
        "scenario_source".into(),
        json!(format!("{} — {}", scenario.id, scenario.title)),
    );
    data.insert("output".into(), json!(output));
    data.insert("observation".into(), serde_json::to_value(observation)?);
    data.insert("poc_evidence".into(), json!(poc_evidence));
    data.insert("findings".into(), json!(findings));
    data.insert("finding_count".into(), json!(findings.len()));
    data.insert("candidate_findings".into(), json!(candidates));
    data.insert("candidate_finding_count".into(), json!(candidates.len()));
    data.insert("verified_findings".into(), json!(verified));
    data.insert("verified_finding_count".into(), json!(verified.len()));
    data.insert("exit_code".into(), json!(exit_code));
    data.insert("exit_status".into(), json!(exit_status));
    data.insert("gated_findings".into(), json!(gated_findings));
    data.insert("gated_finding_count".into(), json!(gated_findings.len()));
    if gate_requested {
        data.insert("finding_gates".into(), json!(finding_gates));
    }
    data.insert("report_dir".into(), json!(report_dir.unwrap_or("")));
    data.insert("execution_profile".into(), json!(profile));
    data.insert(
        "models".into(),
        models
            .map(|m| m.public_description())
            .unwrap_or(json!(null)),
    );
    data.insert("role_outputs".into(), json!(role_outputs));
    data.insert("tool_calls".into(), json!(tool_calls));
    data.insert("runtime_checkpoints".into(), json!(runtime_checkpoints));
    data.insert("provider_attempts".into(), json!(provider_attempts));
    data.insert("runtime_completed".into(), json!(runtime_completed));
    data.insert("run_id".into(), json!(run_id));
    data.insert(
        "rules_of_engagement".into(),
        json!({
            "dry_run": rules_of_engagement.dry_run,
            "rate_limit_per_second": rules_of_engagement.rate_limit_per_second,
            "max_requests": rules_of_engagement.max_requests,
            "max_attempts": rules_of_engagement.max_attempts,
            "focus_urls": rules_of_engagement.focus_urls,
            "focus_paths": rules_of_engagement.focus_paths,
            "avoid_urls": rules_of_engagement.avoid_urls,
            "avoid_paths": rules_of_engagement.avoid_paths
        }),
    );
    data.insert(
        "authorization_profile".into(),
        json!(authorization_profile_name),
    );
    data.insert("request_budget".into(), json!(budget.summary().await));
    for (key, value) in report_files {
        data.insert(key, value);
    }
    if let Some(path) = checkpoint_path.as_deref() {
        let completed = checkpoint::RunCheckpoint {
            schema_version: checkpoint::SCHEMA_VERSION,
            run_id,
            status: "completed".into(),
            phase: "completed".into(),
            target: target.into(),
            scenario_id: Some(scenario.id.clone()),
            execution_profile: Some(profile),
            started_at_unix_ms: started_at,
            updated_at_unix_ms: checkpoint::now_unix_ms(),
            resumable: true,
            result: Some(data.clone()),
        };
        checkpoint::save(path, &completed).await?;
        data.insert(
            "resume".into(),
            checkpoint::metadata(path, &completed, resumed_checkpoint.is_some()),
        );
    }
    if output_format == "text" {
        data.insert("command_output".into(), json!(render_command_output(&data)));
    } else if output_format == "sarif" {
        data.insert(
            "sarif_output".into(),
            json!(reports::render_sarif(&report, &findings).to_string()),
        );
    }
    data.insert("output_format".into(), json!(output_format));
    Ok(data)
}

fn render_command_output(data: &serde_json::Map<String, serde_json::Value>) -> String {
    let value = |key: &str| {
        data.get(key)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    let mut output = format!(
        "Red Dokebi: candidate={} verified={} gated={} exit={}\n",
        value("candidate_finding_count"),
        value("verified_finding_count"),
        value("gated_finding_count"),
        value("exit_code"),
    );
    for (label, key) in [
        ("CANDIDATE", "candidate_findings"),
        ("VERIFIED", "verified_findings"),
    ] {
        if let Some(items) = data.get(key).and_then(serde_json::Value::as_array) {
            for item in items {
                output.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\n",
                    label,
                    item.get("severity")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("info"),
                    item.get("confidence")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("low"),
                    item.get("id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("-"),
                    item.get("title")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("-"),
                ));
            }
        }
    }
    output
}

pub fn parse_error(error: serde_json::Error) -> WorkerResponse {
    WorkerResponse::failure(None, "protocol", error.to_string())
}

pub fn parse_protocol_error(error: anyhow::Error) -> WorkerResponse {
    WorkerResponse::failure(None, "protocol", error.to_string())
}
