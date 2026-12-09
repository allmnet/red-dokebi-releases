use crate::models::{ModelRef, validate_gguf};
use crate::safety::redact;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInfo {
    pub reference: ModelRef,
    pub is_gguf: bool,
    pub size_bytes: Option<u64>,
    pub path: Option<String>,
    pub downloaded: bool,
    pub sha256: Option<String>,
    pub note: String,
}

pub async fn info(
    model: ModelRef,
    download: bool,
    download_dir: Option<&Path>,
    token: Option<String>,
) -> anyhow::Result<ModelInfo> {
    match model {
        ModelRef::Local { path } => {
            let candidate = PathBuf::from(&path);
            let metadata = std::fs::metadata(&candidate).ok();
            if metadata.as_ref().map(|m| m.is_file()).unwrap_or(false) {
                validate_gguf(candidate.file_name().and_then(|v| v.to_str()).unwrap_or(""))?;
            } else if download {
                anyhow::bail!("local model does not exist: {path}");
            }
            Ok(ModelInfo {
                reference: ModelRef::Local { path: path.clone() },
                is_gguf: path.to_ascii_lowercase().ends_with(".gguf"),
                size_bytes: metadata.as_ref().map(std::fs::Metadata::len),
                path: Some(path),
                downloaded: false,
                sha256: None,
                note: "Validated local GGUF metadata. A local-gguf/hf-gguf agent binding can run it through the Rust-managed llama-server child process.".into(),
            })
        }
        ModelRef::HuggingFace {
            repo,
            file,
            revision,
        } => {
            if !download {
                return Ok(ModelInfo {
                    reference: ModelRef::HuggingFace { repo, file, revision },
                    is_gguf: true,
                    size_bytes: None,
                    path: None,
                    downloaded: false,
                    sha256: None,
                    note: "Valid Hugging Face GGUF reference. Set download=true to fetch this single model file; local-gguf/hf-gguf bindings then run it through a separately packaged llama-server child process.".into(),
                });
            }
            let root = download_dir
                .ok_or_else(|| anyhow::anyhow!("download_dir is required when download=true"))?;
            let file_path = safe_download_path(root, &repo, &file)?;
            let endpoint =
                std::env::var("HF_ENDPOINT").unwrap_or_else(|_| "https://huggingface.co".into());
            let base = url::Url::parse(&endpoint)?;
            if base.scheme() != "https" {
                anyhow::bail!("HF_ENDPOINT must use HTTPS");
            }
            let encoded_file: String =
                url::form_urlencoded::byte_serialize(file.as_bytes()).collect();
            let url = format!(
                "{}/{}/resolve/{}/{}?download=true",
                endpoint.trim_end_matches('/'),
                repo,
                urlencoding_component(&revision),
                encoded_file
            );
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::limited(5))
                .build()?;
            let mut request = client.get(url);
            if let Some(token) = token.filter(|v| !v.is_empty()) {
                request = request.bearer_auth(token);
            }
            let response = request.send().await.map_err(|e| {
                anyhow::anyhow!("model download request failed: {}", redact(&e.to_string()))
            })?;
            if response.status() == StatusCode::UNAUTHORIZED
                || response.status() == StatusCode::FORBIDDEN
            {
                anyhow::bail!("model download was not authorized by Hugging Face");
            }
            let response = response.error_for_status()?;
            if let Some(parent) = file_path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let mut output = tokio::fs::File::create(&file_path).await?;
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            let mut stream = response.bytes_stream();
            use futures_util::StreamExt;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                output.write_all(&chunk).await?;
                hasher.update(&chunk);
                total += chunk.len() as u64;
            }
            output.flush().await?;
            Ok(ModelInfo {
                reference: ModelRef::HuggingFace { repo, file, revision },
                is_gguf: true,
                size_bytes: Some(total),
                path: Some(file_path.display().to_string()),
                downloaded: true,
                sha256: Some(format!("{:x}", hasher.finalize())),
                note: "Downloaded GGUF. Verify the model card and license; bind its returned path as gguf_path with kind=local-gguf or hf-gguf to use it through the Rust-managed llama-server.".into(),
            })
        }
    }
}

fn safe_download_path(root: &Path, repo: &str, file: &str) -> anyhow::Result<PathBuf> {
    validate_gguf(file)?;
    let safe_repo = repo.replace('/', "__");
    Ok(root.join(safe_repo).join(file))
}

fn urlencoding_component(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
