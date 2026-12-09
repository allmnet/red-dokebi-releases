use serde::{Deserialize, Serialize};
use std::{process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

const OUTPUT_LIMIT: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerBackend {
    Docker,
    Podman,
}

#[derive(Debug, Clone)]
pub struct ContainerSandbox {
    backend: ContainerBackend,
}

impl ContainerSandbox {
    pub async fn detect() -> anyhow::Result<Self> {
        for (name, backend) in [
            ("docker", ContainerBackend::Docker),
            ("podman", ContainerBackend::Podman),
        ] {
            let mut command = Command::new(name);
            command
                .arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            if matches!(
                timeout(Duration::from_secs(3), command.status()).await,
                Ok(Ok(status)) if status.success()
            ) {
                return Ok(Self { backend });
            }
        }
        anyhow::bail!(
            "ephemeral container sandbox is unavailable; install a working Docker or Podman runtime"
        )
    }

    pub fn backend(&self) -> ContainerBackend {
        self.backend
    }

    pub async fn run(
        &self,
        image: &str,
        command: &[String],
        timeout_seconds: u64,
    ) -> anyhow::Result<SandboxOutput> {
        if image.trim().is_empty()
            || image.starts_with('-')
            || image.chars().any(char::is_whitespace)
            || command.is_empty()
            || command
                .iter()
                .any(|item| item.is_empty() || item.starts_with('-'))
        {
            anyhow::bail!("sandbox image and argv must be explicit non-empty values");
        }
        if timeout_seconds == 0 || timeout_seconds > 60 {
            anyhow::bail!("sandbox timeout must be between 1 and 60 seconds");
        }

        let executable = match self.backend {
            ContainerBackend::Docker => "docker",
            ContainerBackend::Podman => "podman",
        };
        let mut child = Command::new(executable);
        child
            .arg("run")
            .arg("--rm")
            .arg("--pull=never")
            .arg("--network=none")
            .arg("--read-only")
            .arg("--pids-limit=64")
            .arg("--memory=256m")
            .arg("--cpus=1")
            .arg("--cap-drop=ALL")
            .arg("--security-opt=no-new-privileges")
            .arg("--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m")
            .arg("--entrypoint")
            .arg(&command[0])
            .arg(image);
        child.args(&command[1..]);
        child
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut process = child.spawn()?;
        let mut stdout = process.stdout.take().unwrap();
        let mut stderr = process.stderr.take().unwrap();
        let read_output = async {
            let mut stdout_bytes = Vec::new();
            let mut stderr_bytes = Vec::new();
            (&mut stdout)
                .take(OUTPUT_LIMIT + 1)
                .read_to_end(&mut stdout_bytes)
                .await?;
            (&mut stderr)
                .take(OUTPUT_LIMIT + 1)
                .read_to_end(&mut stderr_bytes)
                .await?;
            Ok::<_, std::io::Error>((stdout_bytes, stderr_bytes))
        };
        let (stdout_bytes, stderr_bytes) =
            match timeout(Duration::from_secs(timeout_seconds), read_output).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => {
                    let _ = process.kill().await;
                    anyhow::bail!("sandbox execution timed out after {timeout_seconds}s")
                }
            };
        let status = match timeout(Duration::from_secs(2), process.wait()).await {
            Ok(Ok(status)) => status,
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => {
                let _ = process.kill().await;
                anyhow::bail!("sandbox process did not terminate")
            }
        };
        Ok(SandboxOutput {
            backend: self.backend,
            exit_code: status.code(),
            stdout: bounded_text(stdout_bytes),
            stderr: bounded_text(stderr_bytes),
        })
    }
}

fn bounded_text(mut bytes: Vec<u8>) -> String {
    let truncated = bytes.len() > OUTPUT_LIMIT as usize;
    bytes.truncate(OUTPUT_LIMIT as usize);
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if truncated {
        text.push_str("\n[truncated]");
    }
    text
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxOutput {
    pub backend: ContainerBackend,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_is_serializable() {
        assert_eq!(
            serde_json::to_string(&ContainerBackend::Podman).unwrap(),
            "\"podman\""
        );
    }
}
