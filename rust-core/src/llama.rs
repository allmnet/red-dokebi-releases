use crate::models::{AgentModels, ProviderConfig};
use std::{
    fs::File,
    io::Read,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::process::{Child, Command};

pub struct ModelRuntime {
    models: AgentModels,
    servers: Vec<ManagedLlamaServer>,
}

impl ModelRuntime {
    pub async fn start(models: &AgentModels) -> anyhow::Result<Self> {
        models.validate_for_inference()?;
        let mut servers = Vec::new();
        let mut endpoints = Vec::new();
        let think = resolve_role(&models.think, &mut servers, &mut endpoints).await?;
        let act = resolve_role(&models.act, &mut servers, &mut endpoints).await?;
        let verify = resolve_role(&models.verify, &mut servers, &mut endpoints).await?;
        Ok(Self {
            models: AgentModels { think, act, verify },
            servers,
        })
    }

    pub fn models(&self) -> &AgentModels {
        &self.models
    }

    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        for server in &mut self.servers {
            server.shutdown().await?;
        }
        Ok(())
    }
}

async fn resolve_role(
    config: &ProviderConfig,
    servers: &mut Vec<ManagedLlamaServer>,
    endpoints: &mut Vec<(String, String)>,
) -> anyhow::Result<ProviderConfig> {
    let mut operational = resolve_provider(config, servers, endpoints).await?;
    let mut fallbacks = Vec::new();
    for fallback in &config.fallbacks {
        fallbacks.push(resolve_provider(fallback, servers, endpoints).await?);
    }
    operational.fallbacks = fallbacks;
    Ok(operational)
}

async fn resolve_provider(
    config: &ProviderConfig,
    servers: &mut Vec<ManagedLlamaServer>,
    endpoints: &mut Vec<(String, String)>,
) -> anyhow::Result<ProviderConfig> {
    if !is_local_gguf(config) {
        return Ok(config.clone());
    }
    let binding = binding_key(config)?;
    let base_url = if let Some((_, endpoint)) = endpoints
        .iter()
        .find(|(candidate, _)| candidate == &binding)
    {
        endpoint.clone()
    } else {
        let server = ManagedLlamaServer::start(config).await?;
        let endpoint = server.openai_base_url();
        endpoints.push((binding, endpoint.clone()));
        servers.push(server);
        endpoint
    };
    let mut operational = config.clone();
    operational.provider = "openai-compatible".into();
    operational.base_url = base_url;
    if operational.model.trim().is_empty() {
        operational.model = "red-dokebi-local".to_string();
    }
    operational.fallbacks.clear();
    Ok(operational)
}

pub fn is_local_gguf(config: &ProviderConfig) -> bool {
    matches!(
        config.provider.to_ascii_lowercase().as_str(),
        "local-gguf" | "hf-gguf" | "gguf"
    )
}

struct ManagedLlamaServer {
    child: Child,
    #[cfg(windows)]
    _job: WindowsKillJob,
    base_url: String,
}

impl ManagedLlamaServer {
    async fn start(config: &ProviderConfig) -> anyhow::Result<Self> {
        let model_path = validate_model_path(config)?;
        let executable = find_llama_server()?;
        let port = assigned_loopback_port()?;
        let alias = if config.model.trim().is_empty() {
            "red-dokebi-local".to_string()
        } else {
            config.model.clone()
        };
        let mut command = Command::new(executable);
        add_server_args(
            &mut command,
            &model_path,
            port,
            &alias,
            config.max_context_tokens,
        );
        Self::spawn(command, port, config.timeout_seconds.max(1)).await
    }

    #[cfg(test)]
    async fn start_with_prefix(
        config: &ProviderConfig,
        prefix: &[String],
        program: &Path,
    ) -> anyhow::Result<Self> {
        let model_path = validate_model_path(config)?;
        let port = assigned_loopback_port()?;
        let mut command = Command::new(program);
        for argument in prefix {
            command.arg(argument);
        }
        add_server_args(
            &mut command,
            &model_path,
            port,
            config.model.as_str(),
            config.max_context_tokens,
        );
        Self::spawn(command, port, config.timeout_seconds.max(1)).await
    }

    async fn spawn(mut command: Command, port: u16, timeout_seconds: u64) -> anyhow::Result<Self> {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let child = command.spawn().map_err(|error| {
            anyhow::anyhow!("failed to start llama-server; check RED_DOKEBI_LLAMA_SERVER: {error}")
        })?;
        #[cfg(windows)]
        let job = WindowsKillJob::assign(&child).map_err(|error| {
            anyhow::anyhow!("cannot contain llama-server in a Windows kill job: {error}")
        })?;
        let mut managed = Self {
            child,
            #[cfg(windows)]
            _job: job,
            base_url: format!("http://127.0.0.1:{port}/v1"),
        };
        managed
            .wait_for_health(Duration::from_secs(timeout_seconds))
            .await?;
        Ok(managed)
    }

    async fn wait_for_health(&mut self, timeout: Duration) -> anyhow::Result<()> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(750))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let health_url = format!("{}/health", self.base_url.trim_end_matches("/v1"));
        let result = tokio::time::timeout(timeout, async {
            loop {
                if let Some(status) = self.child.try_wait()? {
                    anyhow::bail!("llama-server exited before health check (status {status})");
                }
                if let Ok(response) = client.get(&health_url).send().await {
                    if response.status().is_success() {
                        return Ok(());
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        match result {
            Ok(value) => value,
            Err(_) => {
                anyhow::bail!("llama-server health check timed out; no inference was attempted")
            }
        }
    }

    fn openai_base_url(&self) -> String {
        self.base_url.clone()
    }

    async fn shutdown(&mut self) -> anyhow::Result<()> {
        if self.child.try_wait()?.is_none() {
            self.child.kill().await?;
            self.child.wait().await?;
        }
        Ok(())
    }
}

impl Drop for ManagedLlamaServer {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

fn add_server_args(
    command: &mut Command,
    model_path: &Path,
    port: u16,
    alias: &str,
    max_context_tokens: Option<u32>,
) {
    command
        .arg("--model")
        .arg(model_path)
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .arg("--alias")
        .arg(alias);
    if let Some(context) = max_context_tokens {
        command.arg("--ctx-size").arg(context.to_string());
    }
}

fn find_llama_server() -> anyhow::Result<PathBuf> {
    if let Some(path) =
        std::env::var_os("RED_DOKEBI_LLAMA_SERVER").filter(|value| !value.is_empty())
    {
        return existing_file(PathBuf::from(path), "RED_DOKEBI_LLAMA_SERVER");
    }
    let executable = std::env::current_exe()?;
    let directory = executable
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cannot determine worker directory for llama-server"))?;
    let candidates = if cfg!(windows) {
        vec![
            directory.join("llama-server.exe"),
            directory.join("llama-server"),
        ]
    } else {
        vec![directory.join("llama-server")]
    };
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    anyhow::bail!(
        "llama-server is missing; set RED_DOKEBI_LLAMA_SERVER or package llama-server next to red-dokebi-core"
    )
}

fn existing_file(path: PathBuf, source: &str) -> anyhow::Result<PathBuf> {
    if !path.is_file() {
        anyhow::bail!("{source} does not point to a file: {}", path.display());
    }
    Ok(path)
}

fn validate_model_path(config: &ProviderConfig) -> anyhow::Result<PathBuf> {
    let raw = config
        .gguf_path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .ok_or_else(|| anyhow::anyhow!("local GGUF binding is missing gguf_path"))?;
    let path = PathBuf::from(raw);
    if !path.is_file() {
        anyhow::bail!("GGUF model does not exist: {}", path.display());
    }
    if !path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("gguf"))
    {
        anyhow::bail!(
            "local model must have a .gguf extension: {}",
            path.display()
        );
    }
    let mut file = File::open(&path)?;
    let mut magic = [0; 4];
    file.read_exact(&mut magic).map_err(|_| {
        anyhow::anyhow!("GGUF model is too small or unreadable: {}", path.display())
    })?;
    if &magic != b"GGUF" {
        anyhow::bail!(
            "model does not have the GGUF file signature: {}",
            path.display()
        );
    }
    Ok(path.canonicalize()?)
}

fn assigned_loopback_port() -> anyhow::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn binding_key(config: &ProviderConfig) -> anyhow::Result<String> {
    let path = validate_model_path(config)?;
    let alias = if config.model.trim().is_empty() {
        "red-dokebi-local"
    } else {
        config.model.trim()
    };
    Ok(format!(
        "{}|{}|{}",
        path.display(),
        alias,
        config.max_context_tokens.unwrap_or(0)
    ))
}

#[cfg(windows)]
struct WindowsKillJob(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl WindowsKillJob {
    fn assign(child: &Child) -> anyhow::Result<Self> {
        use std::{ffi::c_void, mem::size_of, ptr};
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            anyhow::bail!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let job = Self(handle);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            anyhow::bail!(
                "SetInformationJobObject failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let process = child
            .raw_handle()
            .ok_or_else(|| anyhow::anyhow!("llama-server process handle is unavailable"))?;
        if unsafe { AssignProcessToJobObject(job.0, process) } == 0 {
            anyhow::bail!(
                "AssignProcessToJobObject failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(job)
    }
}

#[cfg(windows)]
impl Drop for WindowsKillJob {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openai;
    use std::io::Write;

    fn local_config(path: PathBuf) -> ProviderConfig {
        ProviderConfig {
            provider: "local-gguf".into(),
            gguf_path: Some(path.display().to_string()),
            base_url: String::new(),
            model: "mock-model".into(),
            token: None,
            token_env: None,
            timeout_seconds: 5,
            max_context_tokens: Some(4096),
            fallbacks: vec![],
        }
    }

    #[test]
    fn rejects_non_gguf_magic() {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("bad-{}.gguf", std::process::id()));
        std::fs::write(&path, b"NOPE1234").unwrap();
        let error = validate_model_path(&local_config(path.clone())).unwrap_err();
        assert!(error.to_string().contains("signature"));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn mock_llama_server_completes_and_can_be_terminated() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let target = root.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let model = target.join(format!("mock-{}.gguf", std::process::id()));
        let mut file = File::create(&model).unwrap();
        file.write_all(b"GGUFmock").unwrap();
        drop(file);
        let config = local_config(model.clone());
        let script = root.join("tests").join("mock_llama_server.py");
        let python = if cfg!(windows) { "python" } else { "python3" };
        let mut server = ManagedLlamaServer::start_with_prefix(
            &config,
            &[script.display().to_string()],
            Path::new(python),
        )
        .await
        .unwrap();
        let mut operational = config;
        operational.provider = "openai-compatible".into();
        operational.base_url = server.openai_base_url();
        let response = openai::complete(&operational, "system", "user", 32)
            .await
            .unwrap();
        assert_eq!(response, "mock-local-inference");
        server.shutdown().await.unwrap();
        assert!(server.child.try_wait().unwrap().is_some());
        let _ = std::fs::remove_file(model);
    }
}
