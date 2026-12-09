use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    #[serde(default, rename = "kind", alias = "provider")]
    pub provider: String,
    #[serde(default, alias = "gguf_path")]
    pub gguf_path: Option<String>,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model: String,
    #[serde(default, skip_serializing, alias = "api_key")]
    pub token: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub max_context_tokens: Option<u32>,
    #[serde(default, alias = "provider_fallbacks")]
    pub fallbacks: Vec<ProviderConfig>,
}

fn default_timeout() -> u64 {
    30
}

impl ProviderConfig {
    pub fn token_value(&self) -> Option<String> {
        self.token.clone().or_else(|| {
            self.token_env
                .as_deref()
                .and_then(|name| std::env::var(name).ok())
        })
    }

    pub fn public_description(&self) -> serde_json::Value {
        serde_json::json!({
            "provider": self.provider,
            "gguf_path": self.gguf_path,
            "base_url": self.base_url,
            "model": self.model,
            "token_configured": self.token_value().is_some(),
            "token_env": self.token_env,
            "timeout_seconds": self.timeout_seconds,
            "max_context_tokens": self.max_context_tokens,
            "fallbacks": self.fallbacks.iter().map(Self::public_description).collect::<Vec<_>>()
        })
    }

    pub fn validate_for_inference(&self, role: &str) -> anyhow::Result<()> {
        for (index, fallback) in self.fallbacks.iter().enumerate() {
            fallback.validate_for_inference(&format!("{} fallback {}", role, index + 1))?;
        }
        let kind = self.provider.to_ascii_lowercase();
        if matches!(kind.as_str(), "local-gguf" | "hf-gguf" | "gguf") {
            if self
                .gguf_path
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .is_none()
            {
                anyhow::bail!("{role} role uses local-gguf but gguf_path is empty");
            }
            return Ok(());
        }
        if self.provider.is_empty() || kind == "openai-compatible" || kind == "openai_compatible" {
            if self.base_url.trim().is_empty() || self.model.trim().is_empty() {
                anyhow::bail!("{role} role requires base_url and model");
            }
            return Ok(());
        }
        anyhow::bail!(
            "{role} role has unsupported provider kind: {}",
            self.provider
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentModels {
    pub think: ProviderConfig,
    pub act: ProviderConfig,
    pub verify: ProviderConfig,
}

impl AgentModels {
    pub fn same(config: ProviderConfig) -> Self {
        Self {
            think: config.clone(),
            act: config.clone(),
            verify: config,
        }
    }

    pub fn public_description(&self) -> serde_json::Value {
        serde_json::json!({
            "think": self.think.public_description(),
            "act": self.act.public_description(),
            "verify": self.verify.public_description()
        })
    }

    pub fn validate_for_inference(&self) -> anyhow::Result<()> {
        self.think.validate_for_inference("think")?;
        self.act.validate_for_inference("act")?;
        self.verify.validate_for_inference("verify")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn electron_agent_json_accepts_role_shape_and_hides_key() {
        let agents: AgentModels = serde_json::from_str(
            r#"{"think":{"kind":"openai-compatible","base_url":"http://localhost:8000/v1","model":"m","api_key":"secret","max_context_tokens":8192},"act":{"kind":"openai-compatible","base_url":"http://localhost:8000/v1","model":"m","api_key":"secret"},"verify":{"kind":"openai-compatible","base_url":"http://localhost:8000/v1","model":"m","api_key":"secret"}}"#,
        ).unwrap();
        agents.validate_for_inference().unwrap();
        let public = agents.public_description().to_string();
        assert!(!public.contains("secret"));
        assert_eq!(agents.think.max_context_tokens, Some(8192));
    }

    #[test]
    fn accepts_local_and_hf_gguf_bindings() {
        for kind in ["local-gguf", "hf-gguf"] {
            let config = ProviderConfig {
                provider: kind.into(),
                gguf_path: Some("models\\model.gguf".into()),
                base_url: String::new(),
                model: String::new(),
                token: None,
                token_env: None,
                timeout_seconds: 30,
                max_context_tokens: None,
                fallbacks: vec![],
            };
            assert!(config.validate_for_inference("think").is_ok());
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ModelRef {
    Local {
        path: String,
    },
    HuggingFace {
        repo: String,
        file: String,
        #[serde(default = "main")]
        revision: String,
    },
}

fn main() -> String {
    "main".into()
}

impl ModelRef {
    pub fn parse(reference: &str, revision: &str) -> anyhow::Result<Self> {
        let raw = reference.trim();
        if let Some(rest) = raw.strip_prefix("hf://") {
            let (repo, file) = rest
                .rsplit_once('/')
                .ok_or_else(|| anyhow::anyhow!("HF reference must be hf://owner/repo/file.gguf"))?;
            validate_gguf(file)?;
            validate_repo(repo)?;
            return Ok(Self::HuggingFace {
                repo: repo.into(),
                file: file.into(),
                revision: revision.into(),
            });
        }
        if raw.ends_with(".gguf")
            && !raw.contains("://")
            && raw.split('/').count() == 3
            && !std::path::Path::new(raw).exists()
        {
            let mut pieces = raw.split('/');
            let repo = format!("{}/{}", pieces.next().unwrap(), pieces.next().unwrap());
            let file = pieces.next().unwrap();
            validate_repo(&repo)?;
            validate_gguf(file)?;
            return Ok(Self::HuggingFace {
                repo,
                file: file.into(),
                revision: revision.into(),
            });
        }
        Ok(Self::Local { path: raw.into() })
    }
}

fn validate_repo(repo: &str) -> anyhow::Result<()> {
    if repo.split('/').count() != 2
        || repo.contains(['\\', ':', '?', '#'])
        || repo
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        anyhow::bail!("invalid Hugging Face repository");
    }
    Ok(())
}

pub fn validate_gguf(file: &str) -> anyhow::Result<()> {
    if std::path::Path::new(file)
        .file_name()
        .and_then(|v| v.to_str())
        != Some(file)
        || !file.to_ascii_lowercase().ends_with(".gguf")
    {
        anyhow::bail!("only a single .gguf file is accepted");
    }
    Ok(())
}
