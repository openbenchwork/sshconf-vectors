//! CLI adapter for the Rust crate `russh-config` 0.67.0.
//!
//! Usage:
//!   rust-adapter --version
//!   rust-adapter --config /path/home/.ssh/config --host alpha --keys user,port
//!   rust-adapter --batch < requests.jsonl
//!
//! Output is one JSON object:
//!   {"ok": true, "library": "russh-config", "version": "0.67.0",
//!    "options": {"user": ["alice"]}, "unsupported": []}
//! or {"ok": false, "library": "russh-config", "version": "0.67.0", "error": "..."}

use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use russh_config::{AddKeysToAgent, Config};
use serde_json::{json, Value};

const LIBRARY: &str = "russh-config";
const VERSION: &str = "0.67.0";

fn supported_keys() -> [&'static str; 9] {
    [
        "user",
        "hostname",
        "port",
        "identityfile",
        "proxycommand",
        "proxyjump",
        "addkeystoagent",
        "userknownhostsfile",
        "stricthostkeychecking",
    ]
}

fn add_keys_to_agent_str(value: AddKeysToAgent) -> &'static str {
    match value {
        AddKeysToAgent::Yes => "yes",
        AddKeysToAgent::Confirm => "confirm",
        AddKeysToAgent::Ask => "ask",
        AddKeysToAgent::No => "no",
    }
}

fn field_values(cfg: &Config, key: &str) -> Option<Vec<String>> {
    let hc = &cfg.host_config;
    match key {
        "user" => hc.user.as_ref().map(|v| vec![v.clone()]),
        "hostname" => hc.hostname.as_ref().map(|v| vec![v.clone()]),
        "port" => hc.port.map(|v| vec![v.to_string()]),
        "identityfile" => hc.identity_file.as_ref().map(|files| {
            files
                .iter()
                .map(|p: &PathBuf| p.to_string_lossy().into_owned())
                .collect()
        }),
        "proxycommand" => hc.proxy_command.as_ref().map(|v| vec![v.clone()]),
        "proxyjump" => hc.proxy_jump.as_ref().map(|v| vec![v.clone()]),
        "addkeystoagent" => hc
            .add_keys_to_agent
            .map(|v| vec![add_keys_to_agent_str(v).to_string()]),
        "userknownhostsfile" => hc
            .user_known_hosts_file
            .as_ref()
            .map(|p| vec![p.to_string_lossy().into_owned()]),
        "stricthostkeychecking" => hc
            .strict_host_key_checking
            .map(|v| vec![if v { "yes".to_string() } else { "no".to_string() }]),
        _ => None,
    }
}

fn run_one(req: &Value) -> Value {
    let host = req.get("host").and_then(Value::as_str).unwrap_or("");
    let config_path = req.get("config").and_then(Value::as_str).unwrap_or("");
    if let Some(home) = req.get("home").and_then(Value::as_str) {
        env::set_var("HOME", home);
    }
    let keys: Vec<String> = req
        .get("keys")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_lowercase())
                .collect()
        })
        .unwrap_or_default();

    let contents = match fs::read_to_string(config_path) {
        Ok(c) => c,
        Err(e) => {
            return json!({"ok": false, "library": LIBRARY, "version": VERSION, "error": e.to_string()});
        }
    };
    let cfg = match russh_config::parse(&contents, host) {
        Ok(c) => c,
        Err(e) => {
            return json!({"ok": false, "library": LIBRARY, "version": VERSION, "error": e.to_string()});
        }
    };

    let supported = supported_keys();
    let mut options = serde_json::Map::new();
    let mut unsupported: Vec<String> = Vec::new();
    for key in keys {
        if !supported.contains(&key.as_str()) {
            unsupported.push(key);
            continue;
        }
        if let Some(values) = field_values(&cfg, &key) {
            if !values.is_empty() {
                options.insert(key, json!(values));
            }
        }
    }
    unsupported.sort();
    unsupported.dedup();
    json!({
        "ok": true,
        "library": LIBRARY,
        "version": VERSION,
        "options": Value::Object(options),
        "unsupported": unsupported,
    })
}

fn parse_args(args: &[String]) -> Result<(bool, bool, Option<Value>), String> {
    let mut batch = false;
    let mut show_version = false;
    let mut config = None;
    let mut home = None;
    let mut host = None;
    let mut keys: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" => show_version = true,
            "--batch" => batch = true,
            "--config" => {
                i += 1;
                config = args.get(i).cloned();
            }
            "--home" => {
                i += 1;
                home = args.get(i).cloned();
            }
            "--host" => {
                i += 1;
                host = args.get(i).cloned();
            }
            "--keys" => {
                i += 1;
                if let Some(raw) = args.get(i) {
                    keys = raw.split(',').filter(|k| !k.is_empty()).map(String::from).collect();
                }
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if show_version || batch {
        return Ok((batch, show_version, None));
    }
    let config = config.ok_or_else(|| "--config is required".to_string())?;
    let host = host.ok_or_else(|| "--host is required".to_string())?;
    Ok((
        false,
        false,
        Some(json!({"config": config, "home": home, "host": host, "keys": keys})),
    ))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let (batch, show_version, single) = match parse_args(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    if show_version {
        println!("{LIBRARY} {VERSION}");
        return;
    }
    if batch {
        let stdin = io::stdin();
        let mut stdout = io::stdout();
        for line in stdin.lock().lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let _ = writeln!(stdout, "{}", json!({"ok": false, "library": LIBRARY, "version": VERSION, "error": e.to_string()}));
                    continue;
                }
            };
            let resp = run_one(&req);
            let _ = writeln!(stdout, "{resp}");
            let _ = stdout.flush();
        }
        return;
    }
    let resp = run_one(&single.unwrap_or_else(|| json!({})));
    println!("{resp}");
    if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        std::process::exit(1);
    }
}
