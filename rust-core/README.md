# Red Dokebi Rust Core

`red-dokebi-core` is a **headless, GUI-independent JSON worker** for Electron or
other process hosts. It owns local-model orchestration but never links or loads
GGUF weights in-process: a separately packaged `llama-server` child performs
inference. The active package does not include an egui GUI; `legacy-rust/` is
reference-only.

## Build

```powershell
cd rust-core
cargo check
cargo test
cargo build --release
.\target\release\red-dokebi-core.exe help
```

The binary is self-contained apart from the Rust standard runtime. For Electron
packaging, copy `target\release\red-dokebi-core.exe` to the package's `bin`
directory and set `RED_DOKEBI_CLI` to that file.

## Protocol

The worker supports two compatible transports:

1. **One-shot argv**, matching the existing Electron integration:
   `red-dokebi-core scenarios --scenarios-file ..\scenarios.xml`.
2. **NDJSON on stdin** for a long-lived worker: send one request JSON object per
   line and read one response JSON object per stdout line. Diagnostics never go
   to stdout.

Commands are `scenarios`, `check`, `scan`, `model-info`, and `browser`.

```json
{"id":"1","command":"check","target":"https://example.test","execution_profile":"observation","authorization":{"authorized":true,"scope":["example.test"],"capabilities":["safe-http-probe"]}}
```

```json
{"id":"2","command":"scan","target":"https://example.test","scenario_id":"A05-001","scenarios_file":"../scenarios.xml","authorization":{"authorized":true,"scope":["example.test"],"capabilities":["safe-http-probe"]},"models":{"think":{"provider":"openai-compatible","base_url":"http://127.0.0.1:8080/v1","model":"local-model","token_env":"LOCAL_MODEL_TOKEN"},"act":{"provider":"openai-compatible","base_url":"http://127.0.0.1:8080/v1","model":"local-model","token_env":"LOCAL_MODEL_TOKEN"},"verify":{"provider":"openai-compatible","base_url":"http://127.0.0.1:8080/v1","model":"local-model","token_env":"LOCAL_MODEL_TOKEN"}}}
```

The same provider config may be used for all three roles. `scan` also accepts
argv `--base-url`, `--model`, and `--token-env`, which routes all roles through
that provider. Tokens must not be placed in argv/process listings.
Each role may include a `fallbacks` (or `provider_fallbacks`) array of the same
provider shape. Providers are attempted in order; the response reports attempted
role providers without exposing credentials.

Electron should serialize the selected agent model object to the
`RED_DOKEBI_AGENTS_JSON` environment variable before spawning the worker:

```json
{
  "think": {"kind":"openai-compatible","base_url":"http://127.0.0.1:8080/v1","model":"local-model","api_key":"ENV-INJECTED-SECRET","max_context_tokens":32768},
  "act":   {"kind":"openai-compatible","base_url":"http://127.0.0.1:8080/v1","model":"local-model","api_key":"ENV-INJECTED-SECRET","max_context_tokens":32768},
  "verify":{"kind":"openai-compatible","base_url":"http://127.0.0.1:8080/v1","model":"local-model","api_key":"ENV-INJECTED-SECRET","max_context_tokens":32768}
}
```

Each role object accepts `kind` (`openai-compatible`, `local-gguf`, or `hf-gguf`),
`gguf_path`, `base_url`, `model`, `api_key`, and `max_context_tokens`. A
`local-gguf` or `hf-gguf` binding must point to an existing `.gguf` file with
the `GGUF` signature. Rust starts one loopback-only `llama-server` child for
each distinct local binding, reusing it when the same role configuration is
selected more than once. It waits for `/health`, translates the binding to the
server's OpenAI-compatible `/v1/chat/completions`, and terminates the child
when the scan completes or errors. On Windows the child is also placed in a
kill-on-close Job Object so an Electron cancellation that terminates the Rust
worker does not orphan the server.

The executable is selected from `RED_DOKEBI_LLAMA_SERVER`, otherwise from
`llama-server.exe` / `llama-server` beside `red-dokebi-core.exe`. It is launched
only with `--model`, `--host 127.0.0.1`, `--port <assigned-port>`, `--alias
<role model>`, and optional `--ctx-size <max_context_tokens>`. Startup and
provider calls are bounded by the role's
`timeout_seconds` (30 seconds by default). Missing server, invalid model,
startup timeout, unhealthy server, or process exit fails closed.

`api_key` is never serialized by `ProviderConfig`, returned in `models`,
placed on a `llama-server` command line, logged, or written to reports. Inline
request `models` remain accepted for non-Electron callers;
`RED_DOKEBI_AGENTS_JSON` is used when the request omits `models`.

For one-shot Electron `scan` processes, an optional PoC must be provided as raw
JSON in `RED_DOKEBI_POC_JSON`, not argv. The accepted Electron/camelCase fields
are `method`, `path`, `headers`, `body`, `expectedStatus`,
`expectedBodyContains`, `cleanupMethod`, and `cleanupPath`. If the variable is
absent, the scan is normal and no PoC is required. If the variable is present
but empty or malformed, the worker returns a `protocol` error and performs no
scan. Snake_case fields remain accepted for NDJSON requests.

## Intrusive-lab bounded PoC

A `scan` may include one `poc` object:

```json
{
  "method":"POST",
  "path":"/proof/state",
  "headers":{"content-type":"application/json"},
  "body":"{\"enabled\":true}",
  "expected_status":201,
  "expected_body_contains":"enabled",
  "cleanup_method":"DELETE",
  "cleanup_path":"/proof/state"
}
```

The PoC is rejected unless all of the following are true:

- `execution_profile` is `intrusive-lab`;
- `authorized`, `lab_authorized`, and `isolated_lab` are true;
- package capabilities include `intrusive-lab` and `lab-http-request`;
- each method has its own capability: `lab-http:get`, `lab-http:post`,
  `lab-http:put`, `lab-http:patch`, `lab-http:delete`, or `lab-http:head`.
- `lab-http:get` is also required because the worker records GET evidence before
  and after the proof and after cleanup.

There is no shell/process tool. `lab_http_request` is a fixed HTTP operation:
same-origin absolute paths only, no redirects, a 64KB request/response bound,
and no forwarding `Host`, `Content-Length`, `Connection`, `Transfer-Encoding`,
or proxy authorization headers. Targets default to localhost, RFC1918/link-local,
loopback, or unique-local addresses. A public host is accepted only when its
full URL is explicitly present in the authorized scope.

The output `poc_evidence` contains `before`, `proof`, `after`, optional
`cleanup`, optional `cleanup_after`, and expectation match booleans. Response
headers/body are redacted. If supplied, `cleanup_method` and `cleanup_path`
must be supplied together; cleanup runs after the proof and its method is
independently capability checked.

## Bounded tool runtime

Configured scans use an adaptive ReAct runtime. Models can select one registered
tool per ACT step, while VERIFY can stop the run with `MET`, `NOT_MET`, or
`BLOCKED`. The registry exposes:

- `http.get` and `browser.fetch`: scoped, GET-only, redirect-aware and bounded.
- `browser.navigate` and `browser.screenshot`: scoped Playwright/Electron reads
  in Electron's persistent authenticated profile, including sanitized HAR-style
  request metadata.
- `browser.click` and `browser.fill`: controlled browser interaction requiring
  `controlled-validation`, lab authorization, and `browser-interact`. Fill
  values are never copied into tool results, reports, or checkpoints.
- `file.read` and `source.search`: canonical-path scoped to explicit local roots.
- `sandbox.run`: direct argv (not a host shell) in an ephemeral Docker or Podman
  container with no network, mounts, or Linux capabilities and bounded output.

There is no host shell/process tool. Sandbox execution is omitted from the safe
tool list and fails closed unless `intrusive-lab`, `isolated_lab`,
`lab_authorized`, and `sandbox-exec` are all explicitly present. A working Docker
or Podman runtime must also be detected; otherwise the tool returns an error.

Tool limits are configurable under `runtime` (or top-level run options in the
protocol), including `max_tool_calls`, `max_calls_per_tool`,
`tool_timeout_seconds`, `http_max_bytes`, and `file_max_bytes`. Run events and
provider attempts are returned in the response. Persistent run checkpoints use
`checkpoint_dir`/`run_id`, and `resume_from` returns a completed result without
re-running or resumes a matching incomplete target/scenario.

Each captured HTTP step now retains a redacted logical request alongside its
response. Findings use an explicit `candidate` or `verified` stage. A verified
finding is emitted only when configured status/body expectations match and the
captured before/after response demonstrates a state change; all other results
remain candidates. The reports deliberately state which exploit or impact
claims are not established by the run.

Browser tool calls forward one `{"command":"browser",...}` NDJSON request to the
Electron adapter configured by `RED_DOKEBI_BROWSER_EXECUTABLE`,
`RED_DOKEBI_BROWSER_ENTRY`, and `RED_DOKEBI_BROWSER_PROFILE_DIR`. All paths
must be absolute; missing configuration fails closed. Set `dry_run` on a browser
action to validate scope/capabilities and receive a plan without launching it.

When `reportDir` is supplied, the worker writes `report.json`, `report.md`, and
`findings.sarif` (SARIF 2.1.0). A run checkpoint is written atomically during
the run. `--run-id`, `--checkpoint-dir`, and `--resume-from` are the argv
resume controls; NDJSON/camelCase equivalents are `runId`, `checkpointDir`,
and `resumeFrom`. Resume only accepts a checkpoint whose target and scenario
match the new request.

### Rules of engagement and authorization profiles

`scan` accepts `rules_of_engagement` (or `rulesOfEngagement`) with:

- `avoid_urls` / `avoid_paths`: excluded URL or path prefixes;
- `focus_urls` / `focus_paths`: required URL/path prefixes when non-empty;
- `rate_limit_per_second`: global target-request rate limit;
- `max_requests`: total target requests allowed in the run;
- `max_attempts`: total request attempts, including dry-run attempts;
- `dry_run`: validates and plans the run but sends no target requests.

The worker records `request_budget` in the result. Actual outbound requests,
redirect hops, PoC requests, adaptive HTTP tools, and MCP calls all consume the
same run budget. A denied, avoided, unfocused, over-budget, or malformed
configuration fails closed.

For repeatable ownership, pass `--authorization-profiles-file
<profiles.json>` (or `authorizationProfilesFile`). The file is authoritative
when supplied:

```json
{
  "profiles": [{
    "name": "staging-api",
    "targets": ["https://staging.example.test/api"],
    "authorization": {
      "authorized": true,
      "lab_authorized": false,
      "isolated_lab": false,
      "scope": ["staging.example.test"],
      "capabilities": ["safe-http-probe", "mcp-use"]
    },
    "rules_of_engagement": {
      "focus_paths": ["/api"],
      "avoid_paths": ["/api/admin"],
      "rate_limit_per_second": 2,
      "max_requests": 20,
      "max_attempts": 24,
      "dry_run": false
    }
  }]
}
```

Host selectors are boundary-aware. URL selectors also require a boundary-aware
path prefix. Exactly one profile must match; missing or ambiguous matches block
the scan. Credentials in target URLs are always rejected.

### Authenticated MCP allowlist

Pass `--mcp-config-file <mcp.json>` (or `mcpConfigFile`) to add external MCP
tools. The local file contains complete transport and allowlist definitions;
discovered or unlisted tools are never exposed to the model. Both HTTP and stdio
transports are supported:

```json
{
  "servers": [
    {
      "name": "approved-http",
      "transport": {
        "type": "http",
        "url": "https://mcp.example.test/rpc",
        "bearer_token_env": "APPROVED_MCP_TOKEN"
      },
      "allowed_tools": [
        {
          "name": "search",
          "description": "Search the approved connector",
          "input_schema": {"type": "object"}
        }
      ]
    },
    {
      "name": "approved-local",
      "transport": {
        "type": "stdio",
        "command": "approved-mcp-server.exe",
        "args": [],
        "environment_from_env": {"MCP_TOKEN": "LOCAL_MCP_TOKEN"}
      },
      "allowed_tools": [
        {"name": "read", "description": "Read approved records"}
      ]
    }
  ]
}
```

HTTP MCP requires HTTPS (loopback HTTP is permitted) and an authentication
environment variable, configured either as `bearer_token_env` or in
`headers_from_env`. Stdio environment values are environment-variable names,
not inline secrets. Raw secret values must never be placed in the JSON file.
The target authorization must additionally grant `mcp-use`; listed tools appear
as `mcp.<server>.<tool>`. MCP requests/results are timeout and size bounded and
secret-like response fields are redacted.

### Exact command contract

```powershell
# Development / release output paths
rust-core\target\debug\red-dokebi-core.exe
rust-core\target\release\red-dokebi-core.exe

# Existing argv style, current Electron-compatible commands
red-dokebi-core.exe scenarios --scenarios-file <path>
red-dokebi-core.exe check --target <url> --scope <hosts> --authorized true --profile observation
red-dokebi-core.exe scan --target <url> --scope <hosts> --authorized true --profile observation --scenario-id <id> --scenarios-file <path>
red-dokebi-core.exe model-info --reference <path-or-hf-reference>
```

`ScanRequest` can also be sent as NDJSON with `execution_profile`,
`authorization` (`authorized`, `lab_authorized`, `isolated_lab`, `scope`,
`capabilities`), and `models`; however Electron's recommended path is to keep
agent credentials only in `RED_DOKEBI_AGENTS_JSON`. The compatibility schema
also accepts top-level `executionProfile`, `labAuthorized`, `isolatedLab`,
`capabilities`, `agents`, and `scenarioId`. When top-level `agents` metadata is
present, the worker still requires the runtime configuration from
`RED_DOKEBI_AGENTS_JSON`; it will not execute model secrets from the request.
The one-line request remains the authoritative schema:

```json
{"id":"scan-1","command":"scan","target":"https://example.test","scenario_id":"A05-001","execution_profile":"observation","authorization":{"authorized":true,"lab_authorized":false,"isolated_lab":false,"scope":["example.test"],"capabilities":["safe-http-probe"]}}
```

## GGUF references and downloads

`model-info` accepts a local path or `hf://owner/repository/file.gguf`.
Downloads fetch exactly one `.gguf` data file and return its size and SHA-256:

```json
{"command":"model-info","reference":"hf://owner/model/model-Q4_K_M.gguf","revision":"main","download":true,"download_dir":"models","token_env":"HF_TOKEN"}
```

Downloaded weights are not loaded by the Rust worker itself. To use them, bind
the returned path directly with `kind: local-gguf` and package a compatible
`llama-server` beside the worker. The server is a separate short-lived process,
owned and terminated by Rust.

## Safety model

- Safe default: no authorization, no scope, and therefore no network action.
- Every network action requires `authorized: true`, an explicit host scope, and
  the `safe-http-probe` capability.
- Scope matching is host-boundary aware and redirects are checked.
- Probes are GET-only and support observation, header, TLS, cookie, `robots.txt`,
  and `security.txt` checks.
- `intrusive-lab` additionally requires `isolated_lab: true`,
  `lab_authorized: true`, explicit scope, and `intrusive-lab` capability.
- Intrusive operations are limited to the bounded lab PoC and explicitly
 authorized, capability-gated ephemeral container execution. There is no host
 shell, arbitrary host process, or unscoped payload execution.
- Context is untrusted, bounded, and cannot change policy.

Local `android`, `ios`, and `source` scans are static and scope-bound. APK/IPA
containers are validated without extraction: APK metadata includes the manifest,
permissions, components, DEX/resource presence, and SHA-256; IPA metadata
includes payload `Info.plist` values and embedded provisioning entitlements.
Source analysis inventories bounded file/language statistics, dependency
manifests, and redacted secret-pattern locations. These analyzers do not invoke
build hooks, subprocesses, or network access.

Tokens, cookies, bearer credentials, and common key/secret values are redacted
from responses and provider errors. Provider responses are treated as claims,
not authority; a verifier role is executed when models are configured.
