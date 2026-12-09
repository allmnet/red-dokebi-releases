use anyhow::Result;
use red_dokebi_rust_core::{protocol::WorkerRequest, worker};
use std::{
    env,
    io::{self, BufRead, Write},
};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() > 1 {
        let response =
            match WorkerRequest::from_argv(&args[1..]).and_then(WorkerRequest::with_poc_from_env) {
                Ok(request) => worker::execute(request).await,
                Err(error) => worker::parse_protocol_error(error),
            };
        write_cli_response(&response);
        std::process::exit(response.exit_code());
    }

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<WorkerRequest>(&line) {
            Ok(request) => worker::execute(request).await,
            Err(error) => worker::parse_error(error),
        };
        write_response(&response);
    }
    Ok(())
}

fn write_cli_response(response: &red_dokebi_rust_core::protocol::WorkerResponse) {
    if response.ok {
        let format = response
            .data
            .get("output_format")
            .and_then(serde_json::Value::as_str);
        if format == Some("text") {
            if let Some(text) = response
                .data
                .get("command_output")
                .and_then(serde_json::Value::as_str)
            {
                let mut stdout = io::stdout().lock();
                let _ = stdout.write_all(text.as_bytes());
                let _ = stdout.flush();
                return;
            }
        }
        if format == Some("sarif") {
            if let Some(sarif) = response
                .data
                .get("sarif_output")
                .and_then(serde_json::Value::as_str)
            {
                let mut stdout = io::stdout().lock();
                let _ = writeln!(stdout, "{sarif}");
                let _ = stdout.flush();
                return;
            }
        }
    }
    write_response(response);
}

fn write_response(response: &red_dokebi_rust_core::protocol::WorkerResponse) {
    let mut stdout = io::stdout().lock();
    match serde_json::to_writer(&mut stdout, response) {
        Ok(()) => {
            let _ = writeln!(stdout);
            let _ = stdout.flush();
        }
        Err(error) => {
            let _ = writeln!(io::stderr(), "cannot encode worker response: {error}");
        }
    }
}
