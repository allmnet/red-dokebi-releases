use anyhow::Context;
use plist::Value as PlistValue;
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use zip::ZipArchive;

const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 10_000;
const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_INSPECTED_BYTES: u64 = 48 * 1024 * 1024;
const MAX_SOURCE_FILES: usize = 5_000;
const MAX_SOURCE_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SOURCE_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SOURCE_DEPTH: usize = 24;
const MAX_REPORTED_FILES: usize = 500;
const MAX_SECRET_FINDINGS: usize = 100;
const ANALYSIS_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Serialize)]
pub struct ComponentObservation {
    pub kind: String,
    pub name: String,
    pub exported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretObservation {
    pub kind: String,
    pub path: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalObservation {
    pub category: String,
    pub target: String,
    pub exists: bool,
    pub kind: String,
    pub size_bytes: Option<u64>,
    pub file_count: usize,
    pub extensions: Vec<String>,
    pub package_id: Option<String>,
    pub sha256: Option<String>,
    pub note: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extension_counts: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub language_counts: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<ComponentObservation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub manifest: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependency_manifests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_findings: Vec<SecretObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl LocalObservation {
    fn base(category: &str, target: &str) -> Self {
        Self {
            category: category.to_string(),
            target: target.to_string(),
            exists: true,
            kind: String::new(),
            size_bytes: None,
            file_count: 0,
            extensions: Vec::new(),
            package_id: None,
            sha256: None,
            note: String::new(),
            files: Vec::new(),
            extension_counts: BTreeMap::new(),
            language_counts: BTreeMap::new(),
            permissions: Vec::new(),
            components: Vec::new(),
            manifest: BTreeMap::new(),
            dependency_manifests: Vec::new(),
            secret_findings: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

pub async fn observe(
    category: &str,
    target: &str,
    scope: &[String],
) -> anyhow::Result<LocalObservation> {
    let target_path = PathBuf::from(target);
    validate_local_scope(&target_path, target, scope)?;

    if matches!(category, "android" | "ios")
        && !target_path.exists()
        && looks_like_package_id(target)
    {
        let mut observation = LocalObservation::base(category, target);
        observation.exists = false;
        observation.kind = "package-reference".to_string();
        observation.package_id = Some(target.to_string());
        observation.note =
            "Package reference only; no device state or package contents were accessed."
                .to_string();
        return Ok(observation);
    }
    if !target_path.exists() {
        anyhow::bail!("local target does not exist: {target}");
    }
    let canonical_target = target_path
        .canonicalize()
        .with_context(|| format!("cannot resolve local target: {target}"))?;
    let category = category.to_string();
    let target_label = target.to_string();
    tokio::time::timeout(
        ANALYSIS_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            analyze_local_target(&category, &target_label, &canonical_target)
        }),
    )
    .await
    .map_err(|_| anyhow::anyhow!("local analysis exceeded {ANALYSIS_TIMEOUT:?} timeout"))?
    .context("local analysis worker failed")?
}

fn analyze_local_target(
    category: &str,
    target: &str,
    path: &Path,
) -> anyhow::Result<LocalObservation> {
    let metadata = std::fs::metadata(path)?;
    if metadata.is_file() {
        let extension = path
            .extension()
            .and_then(|v| v.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        return match (category, extension.as_str()) {
            ("android", "apk") => analyze_apk(target, path, metadata.len()),
            ("ios", "ipa") => analyze_ipa(target, path, metadata.len()),
            ("android", _) => anyhow::bail!("android file targets must be .apk artifacts"),
            ("ios", _) => anyhow::bail!("ios file targets must be .ipa artifacts"),
            _ => anyhow::bail!(
                "category {category} expects a source directory or matching mobile artifact"
            ),
        };
    }
    if !metadata.is_dir() || category != "source" {
        anyhow::bail!(
            "category {category} expects an approved source directory or matching mobile artifact"
        );
    }
    analyze_source(target, path)
}

fn validate_local_scope(target: &Path, target_label: &str, scope: &[String]) -> anyhow::Result<()> {
    if scope.is_empty() {
        anyhow::bail!("local source/app scope is empty");
    }
    if looks_like_package_id(target_label) {
        if scope
            .iter()
            .any(|entry| target_label == entry || target_label.starts_with(&format!("{entry}.")))
        {
            return Ok(());
        }
        anyhow::bail!("package reference is outside the approved package scope");
    }
    let target_path = target
        .canonicalize()
        .with_context(|| format!("cannot resolve local target: {}", target.display()))?;
    for entry in scope {
        let entry_path = Path::new(entry);
        if !entry_path.is_absolute() {
            continue;
        }
        if let Ok(canonical_scope) = entry_path.canonicalize() {
            if target_path.starts_with(&canonical_scope) {
                return Ok(());
            }
        }
    }
    anyhow::bail!("local target is outside the approved path scope");
}

fn looks_like_package_id(value: &str) -> bool {
    let mut parts = value.split('.');
    value.contains('.') && parts.next().is_some_and(is_identifier) && parts.all(is_identifier)
}

fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.chars().enumerate().all(|(index, ch)| {
            ch == '_' || ch.is_ascii_alphanumeric() && (index != 0 || !ch.is_ascii_digit())
        })
}

fn open_archive(
    path: &Path,
    category: &str,
) -> anyhow::Result<(ZipArchive<std::fs::File>, Vec<String>)> {
    let file = std::fs::File::open(path)?;
    let mut archive = ZipArchive::new(file)
        .with_context(|| format!("invalid or corrupt {category} ZIP container"))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        anyhow::bail!(
            "{category} archive contains {} entries; maximum is {MAX_ARCHIVE_ENTRIES}",
            archive.len()
        );
    }
    let mut names = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let entry = archive.by_index(index)?;
        let normalized = entry.enclosed_name().ok_or_else(|| {
            anyhow::anyhow!("unsafe archive path at entry {index}: {}", entry.name())
        })?;
        if unsafe_windows_path(&normalized) {
            anyhow::bail!("unsafe archive path at entry {index}: {}", entry.name());
        }
        names.push(entry.name().to_string());
    }
    Ok((archive, names))
}

fn unsafe_windows_path(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir
        )
    })
}

fn hash_file(path: &Path, expected_size: u64) -> anyhow::Result<String> {
    if expected_size > MAX_ARTIFACT_BYTES {
        anyhow::bail!(
            "artifact size {expected_size} exceeds the {} byte safety limit",
            MAX_ARTIFACT_BYTES
        );
    }
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 128 * 1024];
    let mut total = 0_u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > MAX_ARTIFACT_BYTES {
            anyhow::bail!("artifact changed while hashing and exceeds the safety limit");
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn read_limited_entry(
    archive: &mut ZipArchive<std::fs::File>,
    name: &str,
) -> anyhow::Result<Option<Vec<u8>>> {
    let mut file = match archive.by_name(name) {
        Ok(file) if file.is_file() => file,
        Ok(_) => return Ok(None),
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if file.size() > MAX_ENTRY_BYTES {
        anyhow::bail!(
            "archive entry {name} exceeds the {} byte safety limit",
            MAX_ENTRY_BYTES
        );
    }
    let mut bytes = Vec::with_capacity(file.size() as usize);
    (&mut file)
        .take(MAX_ENTRY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ENTRY_BYTES {
        anyhow::bail!("archive entry {name} expanded past the safety limit");
    }
    Ok(Some(bytes))
}

fn analyze_apk(target: &str, path: &Path, size: u64) -> anyhow::Result<LocalObservation> {
    if size > MAX_ARTIFACT_BYTES {
        anyhow::bail!("APK exceeds the {} byte safety limit", MAX_ARTIFACT_BYTES);
    }
    let sha256 = hash_file(path, size)?;
    let (mut archive, names) = open_archive(path, "APK")?;
    if !names.iter().any(|name| name == "AndroidManifest.xml") {
        anyhow::bail!("APK is missing AndroidManifest.xml");
    }
    let manifest_bytes = read_limited_entry(&mut archive, "AndroidManifest.xml")?
        .ok_or_else(|| anyhow::anyhow!("APK manifest is unreadable"))?;
    let (permissions, components, manifest) = parse_android_manifest(&manifest_bytes)?;
    let mut observation = LocalObservation::base("android", target);
    observation.kind = "apk".to_string();
    observation.size_bytes = Some(size);
    observation.file_count = names.len();
    observation.sha256 = Some(sha256);
    observation.permissions = permissions;
    observation.components = components;
    observation.manifest = manifest;
    observation.package_id = observation
        .manifest
        .get("package")
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string);
    observation.extensions = archive_extensions(&names);
    observation.extension_counts = extension_counts(&names);
    if names.iter().any(|name| name == "resources.arsc") {
        let resource_meta = read_limited_entry(&mut archive, "resources.arsc")?;
        let valid = resource_meta
            .as_ref()
            .is_some_and(|bytes| bytes.get(0..2) == Some(&[0x02, 0x00]));
        observation.manifest.insert(
            "resources".to_string(),
            serde_json::json!({
                "present": true,
                "size": resource_meta.as_ref().map(|bytes| bytes.len()),
                "valid_table_header": valid
            }),
        );
    }
    observation.manifest.insert(
        "dex_files".to_string(),
        serde_json::json!(
            names
                .iter()
                .filter(|name| {
                    name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/')
                })
                .count()
        ),
    );
    observation.note =
        "Validated APK container and statically inspected bounded manifest/resources metadata."
            .to_string();
    Ok(observation)
}

fn analyze_ipa(target: &str, path: &Path, size: u64) -> anyhow::Result<LocalObservation> {
    if size > MAX_ARTIFACT_BYTES {
        anyhow::bail!("IPA exceeds the {} byte safety limit", MAX_ARTIFACT_BYTES);
    }
    let sha256 = hash_file(path, size)?;
    let (mut archive, names) = open_archive(path, "IPA")?;
    let info_names: Vec<_> = names
        .iter()
        .filter(|name| is_payload_info_plist(name))
        .cloned()
        .collect();
    if info_names.is_empty() {
        anyhow::bail!("IPA is missing Payload/*.app/Info.plist");
    }
    let mut observation = LocalObservation::base("ios", target);
    observation.kind = "ipa".to_string();
    observation.size_bytes = Some(size);
    observation.file_count = names.len();
    observation.sha256 = Some(sha256);
    observation.extensions = archive_extensions(&names);
    observation.extension_counts = extension_counts(&names);

    let mut inspected = 0_u64;
    for (bundle_index, info_name) in info_names.iter().enumerate() {
        let bytes = read_limited_entry(&mut archive, info_name)?
            .ok_or_else(|| anyhow::anyhow!("IPA Info.plist is unreadable: {info_name}"))?;
        inspected += bytes.len() as u64;
        if inspected > MAX_INSPECTED_BYTES {
            anyhow::bail!("combined IPA metadata exceeds safety limit");
        }
        let plist = PlistValue::from_reader(Cursor::new(&bytes))
            .with_context(|| format!("invalid Info.plist: {info_name}"))?;
        let metadata = apple_info_metadata(&plist);
        let key = if bundle_index == 0 {
            "info_plist".to_string()
        } else {
            format!("info_plist_{bundle_index}")
        };
        observation
            .manifest
            .insert(key, serde_json::Value::Object(metadata.clone()));
        if bundle_index == 0 {
            if let Some(id) = metadata
                .get("CFBundleIdentifier")
                .and_then(serde_json::Value::as_str)
            {
                observation.package_id = Some(id.to_string());
            }
        }
        let bundle_dir = info_name.strip_suffix("Info.plist").unwrap_or_default();
        let profile_name = format!("{bundle_dir}embedded.mobileprovision");
        if let Some(profile) = read_limited_entry(&mut archive, &profile_name)? {
            inspected += profile.len() as u64;
            if inspected > MAX_INSPECTED_BYTES {
                anyhow::bail!("combined IPA metadata exceeds safety limit");
            }
            if let Some(entitlements) = parse_embedded_entitlements(&profile) {
                observation.manifest.insert(
                    if bundle_index == 0 {
                        "entitlements".to_string()
                    } else {
                        format!("entitlements_{bundle_index}")
                    },
                    entitlements,
                );
            } else {
                observation.warnings.push(format!(
                    "No safely decodable entitlement metadata in {profile_name}"
                ));
            }
        }
    }
    if info_names.len() > 1 {
        observation.warnings.push(format!(
            "IPA contains {} app Info.plist entries",
            info_names.len()
        ));
    }
    observation.note =
        "Validated IPA container and statically inspected bounded plist and provisioning metadata."
            .to_string();
    Ok(observation)
}

fn is_payload_info_plist(name: &str) -> bool {
    let parts: Vec<_> = name.split('/').collect();
    parts.len() == 3
        && parts[0] == "Payload"
        && parts[1].ends_with(".app")
        && parts[2] == "Info.plist"
}

fn apple_info_metadata(plist: &PlistValue) -> serde_json::Map<String, serde_json::Value> {
    let keys = [
        "CFBundleIdentifier",
        "CFBundleDisplayName",
        "CFBundleName",
        "CFBundleShortVersionString",
        "CFBundleVersion",
        "CFBundleExecutable",
        "MinimumOSVersion",
        "UIDeviceFamily",
        "UIRequiredDeviceCapabilities",
        "LSApplicationQueriesSchemes",
        "CFBundleURLTypes",
        "NSAppTransportSecurity",
    ];
    let mut output = serde_json::Map::new();
    if let Some(dict) = plist.as_dictionary() {
        for key in keys {
            if let Some(value) = dict.get(key) {
                output.insert(key.to_string(), plist_to_json(value));
            }
        }
    }
    output
}

fn parse_embedded_entitlements(bytes: &[u8]) -> Option<serde_json::Value> {
    let start = bytes.windows(6).position(|part| part == b"<?xml ")?;
    let end = bytes[start..]
        .windows(8)
        .position(|part| part == b"</plist>")?;
    let xml_end = start + end + 8;
    let value = PlistValue::from_reader(Cursor::new(&bytes[start..xml_end])).ok()?;
    let dict = value.as_dictionary()?;
    let entitlements = dict.get("Entitlements")?;
    Some(plist_to_json(entitlements))
}

fn plist_to_json(value: &PlistValue) -> serde_json::Value {
    match value {
        PlistValue::String(value) => serde_json::Value::String(value.clone()),
        PlistValue::Boolean(value) => serde_json::Value::Bool(*value),
        PlistValue::Integer(value) => value
            .as_signed()
            .map(|value| serde_json::json!(value))
            .unwrap_or_else(|| serde_json::json!(value.as_unsigned())),
        PlistValue::Real(value) => serde_json::json!(*value),
        PlistValue::Data(value) => serde_json::Value::String(format!("<{} bytes>", value.len())),
        PlistValue::Date(value) => serde_json::Value::String(value.to_xml_format()),
        PlistValue::Array(value) => {
            serde_json::Value::Array(value.iter().map(plist_to_json).collect())
        }
        PlistValue::Dictionary(value) => serde_json::Value::Object(
            value
                .iter()
                .map(|(key, value)| (key.clone(), plist_to_json(value)))
                .collect(),
        ),
        _ => serde_json::Value::Null,
    }
}

fn analyze_source(target: &str, root: &Path) -> anyhow::Result<LocalObservation> {
    let root = root.canonicalize()?;
    let mut collected = Vec::new();
    collect_source_files(&root, &root, 0, &mut collected)?;
    collected.sort();

    let mut observation = LocalObservation::base("source", target);
    observation.kind = "source-directory".to_string();
    observation.file_count = collected.len();
    observation.extensions = archive_extensions_from_paths(&collected);
    let mut scanned_bytes = 0_u64;
    let secret_matcher = secret_matcher()?;

    for path in &collected {
        let relative = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if observation.files.len() < MAX_REPORTED_FILES {
            observation.files.push(relative.clone());
        }
        let extension = extension_of(path);
        if !extension.is_empty() {
            *observation
                .extension_counts
                .entry(extension.clone())
                .or_default() += 1;
        }
        let language = language_for(path);
        *observation.language_counts.entry(language).or_default() += 1;
        if dependency_manifest(&relative) {
            observation.dependency_manifests.push(relative.clone());
        }
        let metadata = std::fs::metadata(path)?;
        if metadata.len() > MAX_SOURCE_FILE_BYTES
            || scanned_bytes >= MAX_SOURCE_TOTAL_BYTES
            || metadata.len() > scanned_bytes_limit(scanned_bytes)
        {
            continue;
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(metadata.len() + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 != metadata.len() {
            observation
                .warnings
                .push(format!("Source file changed during analysis: {relative}"));
            continue;
        }
        scanned_bytes += bytes.len() as u64;
        if !looks_like_text(&bytes) {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            for (line_index, line) in text.lines().enumerate() {
                if observation.secret_findings.len() >= MAX_SECRET_FINDINGS {
                    break;
                }
                for (kind, expression) in &secret_matcher {
                    if expression.is_match(line) {
                        observation.secret_findings.push(SecretObservation {
                            kind: (*kind).to_string(),
                            path: relative.clone(),
                            line: line_index + 1,
                        });
                        break;
                    }
                }
            }
        }
    }
    observation.dependency_manifests.sort();
    observation.note =
        "Safely inventoried scoped source files and scanned bounded text for language, dependency, and secret signals. No build hooks, subprocesses, or network access were used."
            .to_string();
    if collected.len() >= MAX_SOURCE_FILES {
        observation.warnings.push(format!(
            "Source inventory reached the {MAX_SOURCE_FILES}-file cap"
        ));
    }
    if scanned_bytes >= MAX_SOURCE_TOTAL_BYTES {
        observation.warnings.push(format!(
            "Secret scan reached the {MAX_SOURCE_TOTAL_BYTES}-byte cap"
        ));
    }
    Ok(observation)
}

fn collect_source_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> anyhow::Result<()> {
    if out.len() >= MAX_SOURCE_FILES {
        return Ok(());
    }
    if depth > MAX_SOURCE_DEPTH {
        anyhow::bail!("source directory nesting exceeds {MAX_SOURCE_DEPTH}");
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if matches!(
                name.as_str(),
                ".git"
                    | ".hg"
                    | ".svn"
                    | "node_modules"
                    | "target"
                    | "build"
                    | ".next"
                    | "dist"
                    | "vendor"
                    | ".venv"
                    | "venv"
            ) {
                continue;
            }
            collect_source_files(root, &path, depth + 1, out)?;
            if out.len() >= MAX_SOURCE_FILES {
                return Ok(());
            }
        } else if file_type.is_file() {
            let canonical = path.canonicalize()?;
            if !canonical.starts_with(root) {
                anyhow::bail!(
                    "source file resolved outside the approved scope: {}",
                    path.display()
                );
            }
            out.push(canonical);
            if out.len() >= MAX_SOURCE_FILES {
                return Ok(());
            }
        }
    }
    Ok(())
}

fn scanned_bytes_limit(scanned: u64) -> u64 {
    MAX_SOURCE_TOTAL_BYTES.saturating_sub(scanned)
}

fn looks_like_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0)
        && bytes
            .iter()
            .take(4096)
            .filter(|byte| byte.is_ascii_control() && !matches!(byte, b'\n' | b'\r' | b'\t'))
            .count()
            < 32
}

fn secret_matcher() -> anyhow::Result<Vec<(&'static str, Regex)>> {
    Ok(vec![
        (
            "private-key",
            Regex::new(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")?,
        ),
        (
            "aws-access-key",
            Regex::new(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")?,
        ),
        (
            "github-token",
            Regex::new(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")?,
        ),
        (
            "credential-assignment",
            Regex::new(
                r#"(?i)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|password|passwd|secret)\b(?:\s*:[^=\r\n;]{1,40})?\s*=\s*["'][^"']{6,}["']"#,
            )?,
        ),
    ])
}

fn extension_of(path: &Path) -> String {
    path.extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn extension_counts(names: &[String]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for name in names {
        let extension = extension_of(Path::new(name));
        if !extension.is_empty() {
            *counts.entry(extension).or_default() += 1;
        }
    }
    counts
}

fn archive_extensions(names: &[String]) -> Vec<String> {
    let extensions: BTreeSet<_> = names
        .iter()
        .map(|name| extension_of(Path::new(name)))
        .filter(|extension| !extension.is_empty())
        .collect();
    extensions.into_iter().take(40).collect()
}

fn archive_extensions_from_paths(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|path| extension_of(path))
        .filter(|extension| !extension.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(40)
        .collect()
}

fn language_for(path: &Path) -> String {
    match path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "dockerfile" => "Dockerfile",
        "makefile" => "Make",
        _ => match extension_of(path).as_str() {
            "rs" => "Rust",
            "c" | "h" => "C",
            "cc" | "cpp" | "cxx" | "hpp" => "C++",
            "cs" => "C#",
            "go" => "Go",
            "java" => "Java",
            "kt" | "kts" => "Kotlin",
            "swift" => "Swift",
            "m" => "Objective-C",
            "js" | "mjs" | "cjs" => "JavaScript",
            "jsx" => "JavaScript React",
            "ts" => "TypeScript",
            "tsx" => "TypeScript React",
            "py" => "Python",
            "rb" => "Ruby",
            "php" => "PHP",
            "sh" | "bash" => "Shell",
            "ps1" => "PowerShell",
            "sql" => "SQL",
            "html" | "htm" => "HTML",
            "css" | "scss" | "less" => "CSS",
            "json" => "JSON",
            "xml" => "XML",
            "yaml" | "yml" => "YAML",
            "toml" => "TOML",
            "md" | "mdx" => "Markdown",
            _ => "Other",
        },
    }
    .to_string()
}

fn dependency_manifest(relative: &str) -> bool {
    let name = Path::new(relative)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    matches!(
        name,
        "Cargo.toml"
            | "Cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "requirements.txt"
            | "Pipfile"
            | "Pipfile.lock"
            | "poetry.lock"
            | "pyproject.toml"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "Gemfile"
            | "Gemfile.lock"
            | "composer.json"
            | "composer.lock"
            | "Package.swift"
            | "Podfile"
            | "Cartfile"
            | "mix.exs"
            | "mix.lock"
            | "pubspec.yaml"
    ) || name.starts_with("requirements-") && name.ends_with(".txt")
}

fn parse_android_manifest(
    bytes: &[u8],
) -> anyhow::Result<(
    Vec<String>,
    Vec<ComponentObservation>,
    BTreeMap<String, serde_json::Value>,
)> {
    if bytes.starts_with(b"<?xml") {
        parse_text_android_manifest(bytes)
    } else if bytes.len() >= 8 && u16_at(bytes, 0) == Some(0x0003) {
        parse_binary_android_manifest(bytes)
    } else {
        anyhow::bail!("AndroidManifest.xml has an unsupported or corrupt format")
    }
}

fn parse_text_android_manifest(
    bytes: &[u8],
) -> anyhow::Result<(
    Vec<String>,
    Vec<ComponentObservation>,
    BTreeMap<String, serde_json::Value>,
)> {
    let text = std::str::from_utf8(bytes).context("text Android manifest is not UTF-8")?;
    let mut permissions = BTreeSet::new();
    let mut components = Vec::new();
    let mut manifest = BTreeMap::new();
    let mut reader = quick_xml::Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    loop {
        match reader.read_event_into(&mut buffer)? {
            quick_xml::events::Event::Start(element) | quick_xml::events::Event::Empty(element) => {
                let name = element.name();
                let tag = std::str::from_utf8(name.as_ref())?
                    .rsplit(':')
                    .next()
                    .unwrap_or("");
                if tag == "manifest" {
                    for attribute in element.attributes().with_checks(false) {
                        let attribute = attribute?;
                        let key = local_name(attribute.key.as_ref());
                        if matches!(key, "package" | "versionCode" | "versionName") {
                            manifest.insert(
                                key.to_string(),
                                serde_json::json!(attribute.unescape_value()?),
                            );
                        }
                    }
                } else if tag.starts_with("uses-permission") {
                    if let Some(name) = find_xml_attribute(&element, "name")? {
                        permissions.insert(name);
                    }
                } else if matches!(
                    tag,
                    "activity" | "activity-alias" | "service" | "receiver" | "provider"
                ) {
                    components.push(ComponentObservation {
                        kind: tag.to_string(),
                        name: find_xml_attribute(&element, "name")?.unwrap_or_default(),
                        exported: find_xml_attribute(&element, "exported")?
                            .and_then(|value| parse_xml_bool(&value)),
                        enabled: find_xml_attribute(&element, "enabled")?
                            .and_then(|value| parse_xml_bool(&value)),
                    });
                }
                if tag == "uses-sdk" {
                    for key in ["minSdkVersion", "targetSdkVersion", "maxSdkVersion"] {
                        if let Some(value) = find_xml_attribute(&element, key)? {
                            manifest.insert(key.to_string(), serde_json::json!(value));
                        }
                    }
                }
            }
            quick_xml::events::Event::Eof => break,
            _ => {}
        }
        buffer.clear();
    }
    Ok((permissions.into_iter().collect(), components, manifest))
}

fn find_xml_attribute(
    element: &quick_xml::events::BytesStart<'_>,
    wanted: &str,
) -> anyhow::Result<Option<String>> {
    for attribute in element.attributes().with_checks(false) {
        let attribute = attribute?;
        if local_name(attribute.key.as_ref()) == wanted {
            return Ok(Some(attribute.unescape_value()?.into_owned()));
        }
    }
    Ok(None)
}

fn local_name(name: &[u8]) -> &str {
    std::str::from_utf8(name)
        .unwrap_or("")
        .rsplit(':')
        .next()
        .unwrap_or("")
}

fn parse_xml_bool(value: &str) -> Option<bool> {
    match value {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_binary_android_manifest(
    bytes: &[u8],
) -> anyhow::Result<(
    Vec<String>,
    Vec<ComponentObservation>,
    BTreeMap<String, serde_json::Value>,
)> {
    let root_size = u32_at(bytes, 4).ok_or_else(|| anyhow::anyhow!("truncated AXML"))? as usize;
    if root_size < 8 || root_size > bytes.len() {
        anyhow::bail!("AXML declared size is outside the inspected manifest");
    }
    let mut strings = Vec::new();
    let mut elements = Vec::new();
    let mut offset = u16_at(bytes, 2).unwrap_or(8) as usize;
    while offset.saturating_add(8) <= root_size {
        let chunk_type = u16_at(bytes, offset).unwrap_or(0);
        let header_size = u16_at(bytes, offset + 2).unwrap_or(0) as usize;
        let chunk_size = u32_at(bytes, offset + 4).unwrap_or(0) as usize;
        if header_size < 8 || chunk_size < header_size || offset + chunk_size > root_size {
            anyhow::bail!("invalid AXML chunk at offset {offset}");
        }
        match chunk_type {
            0x0001 => strings = parse_axml_string_pool(&bytes[offset..offset + chunk_size])?,
            0x0102 => {
                if let Some(element) =
                    parse_axml_start_element(&bytes[offset..offset + chunk_size], &strings)?
                {
                    elements.push(element);
                }
            }
            _ => {}
        }
        offset += chunk_size;
    }
    if strings.is_empty() || elements.is_empty() {
        anyhow::bail!("AXML manifest contained no decodable elements");
    }
    let mut permissions = BTreeSet::new();
    let mut components = Vec::new();
    let mut metadata = BTreeMap::new();
    for (tag, attributes) in elements {
        if tag == "manifest" {
            copy_axml_values(
                &attributes,
                &["package", "versionCode", "versionName"],
                &mut metadata,
            );
        } else if tag.starts_with("uses-permission") {
            if let Some(name) = attributes.get("name") {
                permissions.insert(name.clone());
            }
        } else if matches!(
            tag.as_str(),
            "activity" | "activity-alias" | "service" | "receiver" | "provider"
        ) {
            components.push(ComponentObservation {
                kind: tag,
                name: attributes.get("name").cloned().unwrap_or_default(),
                exported: attributes
                    .get("exported")
                    .and_then(|value| parse_xml_bool(value)),
                enabled: attributes
                    .get("enabled")
                    .and_then(|value| parse_xml_bool(value)),
            });
        } else if tag == "uses-sdk" {
            copy_axml_values(
                &attributes,
                &["minSdkVersion", "targetSdkVersion", "maxSdkVersion"],
                &mut metadata,
            );
        }
    }
    Ok((permissions.into_iter().collect(), components, metadata))
}

fn copy_axml_values(
    attributes: &BTreeMap<String, String>,
    keys: &[&str],
    output: &mut BTreeMap<String, serde_json::Value>,
) {
    for key in keys {
        if let Some(value) = attributes.get(*key) {
            if let Ok(number) = value.parse::<u64>() {
                output.insert((*key).to_string(), serde_json::json!(number));
            } else {
                output.insert((*key).to_string(), serde_json::json!(value));
            }
        }
    }
}

fn parse_axml_string_pool(bytes: &[u8]) -> anyhow::Result<Vec<String>> {
    if bytes.len() < 28 {
        anyhow::bail!("truncated AXML string pool");
    }
    let count = u32_at(bytes, 8).unwrap_or(0) as usize;
    let flags = u32_at(bytes, 16).unwrap_or(0);
    let strings_start = u32_at(bytes, 20).unwrap_or(0) as usize;
    let offsets_start = 28_usize;
    if count > 100_000 || strings_start >= bytes.len() || offsets_start + count * 4 > strings_start
    {
        anyhow::bail!("invalid AXML string pool dimensions");
    }
    let mut strings = Vec::with_capacity(count);
    for index in 0..count {
        let relative = u32_at(bytes, offsets_start + index * 4).unwrap_or(u32::MAX) as usize;
        let start = strings_start
            .checked_add(relative)
            .ok_or_else(|| anyhow::anyhow!("invalid AXML string offset"))?;
        if start >= bytes.len() {
            anyhow::bail!("AXML string offset outside pool");
        }
        let value = if flags & 0x100 != 0 {
            let (_, length_bytes) = decode_length_utf8(&bytes[start..])?;
            let (_, value_bytes) = decode_length_utf8(&bytes[start + length_bytes..])?;
            let value_start = start + length_bytes + value_bytes;
            let value_end = bytes[value_start..]
                .iter()
                .position(|byte| *byte == 0)
                .map(|relative| value_start + relative)
                .unwrap_or(bytes.len())
                .min(bytes.len());
            String::from_utf8_lossy(&bytes[value_start..value_end]).into_owned()
        } else {
            let (length, prefix) = decode_length_utf16(&bytes[start..])?;
            let value_start = start + prefix;
            let value_end = value_start
                .checked_add(length * 2)
                .ok_or_else(|| anyhow::anyhow!("AXML UTF-16 string length overflow"))?;
            if value_end > bytes.len() {
                anyhow::bail!("AXML UTF-16 string exceeds pool");
            }
            let units: Vec<_> = bytes[value_start..value_end]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        };
        strings.push(value);
    }
    Ok(strings)
}

fn decode_length_utf8(bytes: &[u8]) -> anyhow::Result<(usize, usize)> {
    let first = *bytes
        .first()
        .ok_or_else(|| anyhow::anyhow!("truncated UTF-8 length"))?;
    if first & 0x80 == 0 {
        Ok((first as usize, 1))
    } else {
        let second = *bytes
            .get(1)
            .ok_or_else(|| anyhow::anyhow!("truncated UTF-8 length"))?;
        Ok((((first as usize & 0x7f) << 8) | second as usize, 2))
    }
}

fn decode_length_utf16(bytes: &[u8]) -> anyhow::Result<(usize, usize)> {
    let first = u16_at(bytes, 0).ok_or_else(|| anyhow::anyhow!("truncated UTF-16 length"))?;
    if first & 0x8000 == 0 {
        Ok((first as usize, 2))
    } else {
        let second = u16_at(bytes, 2).ok_or_else(|| anyhow::anyhow!("truncated UTF-16 length"))?;
        Ok((((first as usize & 0x7fff) << 16) | second as usize, 4))
    }
}

fn parse_axml_start_element(
    chunk: &[u8],
    strings: &[String],
) -> anyhow::Result<Option<(String, BTreeMap<String, String>)>> {
    if chunk.len() < 36 {
        anyhow::bail!("truncated AXML start-element chunk");
    }
    let name_index = u32_at(chunk, 20).unwrap_or(u32::MAX);
    let tag = strings
        .get(name_index as usize)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("AXML element name index is invalid"))?;
    let attribute_start = u16_at(chunk, 24).unwrap_or(20) as usize;
    let attribute_size = u16_at(chunk, 26).unwrap_or(20) as usize;
    let attribute_count = u16_at(chunk, 28).unwrap_or(0) as usize;
    if attribute_size < 20 || attribute_start < 20 {
        anyhow::bail!("invalid AXML attribute dimensions");
    }
    let start = 16_usize + attribute_start;
    let end = start
        .checked_add(attribute_count.saturating_mul(attribute_size))
        .ok_or_else(|| anyhow::anyhow!("AXML attribute length overflow"))?;
    if end > chunk.len() {
        anyhow::bail!("AXML attributes exceed start-element chunk");
    }
    let mut attributes = BTreeMap::new();
    for index in 0..attribute_count {
        let offset = start + index * attribute_size;
        let name_index = u32_at(chunk, offset + 4).unwrap_or(u32::MAX);
        let raw_index = u32_at(chunk, offset + 8).unwrap_or(u32::MAX);
        let data_type = chunk.get(offset + 15).copied().unwrap_or(0);
        let data = u32_at(chunk, offset + 16).unwrap_or(0);
        let name = strings
            .get(name_index as usize)
            .ok_or_else(|| anyhow::anyhow!("AXML attribute name index is invalid"))?;
        let value = if raw_index as usize != u32::MAX as usize {
            strings
                .get(raw_index as usize)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("AXML attribute raw value index is invalid"))?
        } else {
            match data_type {
                0x03 => strings
                    .get(data as usize)
                    .cloned()
                    .unwrap_or_else(|| format!("@string/{data:x}")),
                0x10 => data.to_string(),
                0x12 => if data == 0 { "false" } else { "true" }.to_string(),
                _ => format!("0x{data:08x}"),
            }
        };
        attributes.insert(name.clone(), value);
    }
    Ok(Some((tag, attributes)))
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let pair = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([pair[0], pair[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let bytes = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[tokio::test]
    async fn source_analyzer_finds_languages_manifests_and_secrets() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("src")).unwrap();
        std::fs::write(
            temp.path().join("src").join("main.rs"),
            "const API_KEY: &str = \"sk-not-a-real-secret\";\n",
        )
        .unwrap();
        std::fs::write(temp.path().join("Cargo.toml"), "[package]\nname='sample'\n").unwrap();

        let observation = observe(
            "source",
            temp.path().to_string_lossy().as_ref(),
            &[temp.path().to_string_lossy().to_string()],
        )
        .await
        .unwrap();
        assert_eq!(observation.category, "source");
        assert_eq!(observation.file_count, 2);
        assert_eq!(observation.language_counts.get("Rust"), Some(&1));
        assert!(
            observation
                .dependency_manifests
                .contains(&"Cargo.toml".to_string())
        );
        assert_eq!(
            observation
                .secret_findings
                .first()
                .map(|item| item.kind.as_str()),
            Some("credential-assignment")
        );
    }

    #[tokio::test]
    async fn source_analysis_rejects_out_of_scope_path() {
        let allowed = tempfile::tempdir().unwrap();
        let denied = tempfile::tempdir().unwrap();
        assert!(
            observe(
                "source",
                denied.path().to_string_lossy().as_ref(),
                &[allowed.path().to_string_lossy().to_string()],
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn package_reference_requires_package_prefix_scope() {
        let observation = observe("android", "com.example.lab", &["com.example".to_string()])
            .await
            .unwrap();
        assert_eq!(observation.kind, "package-reference");
        assert_eq!(observation.package_id.as_deref(), Some("com.example.lab"));
        assert!(
            observe("android", "com.other.app", &["com.example".to_string()])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn android_analyzer_reads_safe_text_manifest() {
        let temp = tempfile::tempdir().unwrap();
        let apk = temp.path().join("sample.apk");
        create_zip(
            &apk,
            &[
                (
                    "AndroidManifest.xml",
                    br#"<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.sample"><uses-permission android:name="android.permission.INTERNET"/><uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35"/><application android:debuggable="false"><activity android:name=".MainActivity" android:exported="true"/></application></manifest>"#,
                ),
                ("classes.dex", b"not-a-real-dex"),
            ],
        );
        let observation = observe(
            "android",
            apk.to_string_lossy().as_ref(),
            &[temp.path().to_string_lossy().to_string()],
        )
        .await
        .unwrap();
        assert_eq!(
            observation.package_id.as_deref(),
            Some("com.example.sample")
        );
        assert_eq!(
            observation.manifest.get("package"),
            Some(&serde_json::json!("com.example.sample"))
        );
        assert_eq!(
            observation.permissions,
            vec!["android.permission.INTERNET".to_string()]
        );
        assert_eq!(observation.components[0].exported, Some(true));
    }

    #[tokio::test]
    async fn ipa_analyzer_reads_info_plist_and_entitlements() {
        let temp = tempfile::tempdir().unwrap();
        let ipa = temp.path().join("sample.ipa");
        let info = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>org.example.sample</string><key>CFBundleVersion</key><string>2</string><key>MinimumOSVersion</key><string>16.0</string></dict></plist>"#;
        let profile = br#"signature-prefix <?xml version="1.0"?><plist version="1.0"><dict><key>Entitlements</key><dict><key>application-identifier</key><string>TEAM.org.example.sample</string><key>get-task-allow</key><false/></dict></dict></plist> signature-suffix"#;
        create_zip(
            &ipa,
            &[
                ("Payload/Sample.app/Info.plist", info),
                ("Payload/Sample.app/embedded.mobileprovision", profile),
            ],
        );

        let observation = observe(
            "ios",
            ipa.to_string_lossy().as_ref(),
            &[temp.path().to_string_lossy().to_string()],
        )
        .await
        .unwrap();
        assert_eq!(
            observation.package_id.as_deref(),
            Some("org.example.sample")
        );
        assert!(observation.manifest.contains_key("entitlements"));
    }

    #[tokio::test]
    async fn archive_path_traversal_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let apk = temp.path().join("unsafe.apk");
        create_zip(
            &apk,
            &[
                ("AndroidManifest.xml", b"<manifest package=\"x\"/>"),
                ("../escape.txt", b"no"),
            ],
        );
        assert!(
            observe(
                "android",
                apk.to_string_lossy().as_ref(),
                &[temp.path().to_string_lossy().to_string()],
            )
            .await
            .is_err()
        );
    }

    fn create_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = std::fs::File::create(path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        for (name, bytes) in entries {
            writer
                .start_file(*name, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap();
    }
}
