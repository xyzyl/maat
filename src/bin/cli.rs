//! MAAT CLI — zero-infrastructure mode.
//!
//! Usage:
//!   maat keygen [--output <path>]
//!   maat delegate --principal <keyfile> --agent-pubkey <keyfile> --scope <scope> [options]
//!   maat verify <object.json>
//!   maat inspect <object.json>
//!   maat revoke --principal <keyfile> --delegation-id <id>

use maat::*;
use maat::scope::ScopeExpr;
use maat::revocation::Revocation;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::env;
use std::fs;
use std::process;

fn usage() {
    eprintln!("MAAT CLI v0.1.0 — zero-infrastructure mode");
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  maat keygen [--output <file>]        Generate a new Ed25519 keypair");
    eprintln!("  maat delegate [options]              Create a signed delegation");
    eprintln!("  maat verify <file.json>              Verify an MAAT object's signature");
    eprintln!("  maat inspect <file.json>             Display an MAAT object's contents");
    eprintln!("  maat revoke [options]                Revoke a delegation");
    eprintln!();
    eprintln!("Delegation options:");
    eprintln!("  --principal <keyfile>      Path to principal's key.json");
    eprintln!("  --agent-pubkey <keyfile>   Path to agent's key.json (public key)");
    eprintln!("  --scope <scopes>           Comma-separated scope atoms");
    eprintln!("  --deny <scopes>            Comma-separated deny atoms (optional)");
    eprintln!("  --max-value <amount>       Max value in cents, e.g. 50000 for $500");
    eprintln!("  --currency <code>          Currency code (default: USD)");
    eprintln!("  --lifetime <seconds>       Delegation lifetime (default: 3600)");
    eprintln!("  --max-depth <n>            Max sub-delegation depth (default: 0)");
    eprintln!("  --output <file>            Output file (default: stdout)");
    eprintln!();
    eprintln!("Revocation options:");
    eprintln!("  --principal <keyfile>       Path to principal's key.json");
    eprintln!("  --delegation-id <b64>       Base64url ObjectId of delegation to revoke");
    eprintln!("  --reason <reason>           voluntary|key_compromise|policy_change");
    eprintln!("  --output <file>             Output file (default: stdout)");
}

/// Key file format: { "seed_b64": "...", "public_key_b64": "...", "algorithm": "ed25519" }
#[derive(serde::Serialize, serde::Deserialize)]
struct KeyFile {
    seed_b64: Option<String>,
    public_key_b64: String,
    algorithm: String,
}

fn keygen(args: &[String]) {
    let mut rng_bytes = [0u8; 32];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut rng_bytes);

    let kp = Keypair::from_seed(rng_bytes);

    let keyfile = KeyFile {
        seed_b64: Some(URL_SAFE_NO_PAD.encode(rng_bytes)),
        public_key_b64: URL_SAFE_NO_PAD.encode(&kp.public_key.key_data),
        algorithm: "ed25519".into(),
    };

    let json = serde_json::to_string_pretty(&keyfile).unwrap();

    if let Some(output_path) = get_arg(args, "--output") {
        fs::write(&output_path, &json).unwrap_or_else(|e| {
            eprintln!("Error writing to {}: {}", output_path, e);
            process::exit(1);
        });
        eprintln!("Key generated and saved to {}", output_path);
    } else {
        println!("{}", json);
    }

    eprintln!("Public key: {}", keyfile.public_key_b64);
    eprintln!("IMPORTANT: The seed is your secret key. Keep this file safe.");
}

fn load_keypair(path: &str) -> Keypair {
    let data = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("Error reading {}: {}", path, e);
        process::exit(1);
    });
    let keyfile: KeyFile = serde_json::from_str(&data).unwrap_or_else(|e| {
        eprintln!("Error parsing {}: {}", path, e);
        process::exit(1);
    });
    let seed_b64 = keyfile.seed_b64.unwrap_or_else(|| {
        eprintln!("Key file {} has no seed (public key only). Need full key for signing.", path);
        process::exit(1);
    });
    let seed_bytes = URL_SAFE_NO_PAD.decode(&seed_b64).unwrap_or_else(|e| {
        eprintln!("Error decoding seed: {}", e);
        process::exit(1);
    });
    let seed: [u8; 32] = seed_bytes.try_into().unwrap_or_else(|_| {
        eprintln!("Seed must be exactly 32 bytes");
        process::exit(1);
    });
    Keypair::from_seed(seed)
}

fn load_public_key(path: &str) -> PublicKey {
    let data = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("Error reading {}: {}", path, e);
        process::exit(1);
    });
    let keyfile: KeyFile = serde_json::from_str(&data).unwrap_or_else(|e| {
        eprintln!("Error parsing {}: {}", path, e);
        process::exit(1);
    });
    let key_bytes = URL_SAFE_NO_PAD.decode(&keyfile.public_key_b64).unwrap_or_else(|e| {
        eprintln!("Error decoding public key: {}", e);
        process::exit(1);
    });
    PublicKey {
        algorithm: SignatureAlgorithm::Ed25519,
        key_data: key_bytes,
    }
}

fn get_arg(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn delegate(args: &[String]) {
    let principal_path = get_arg(args, "--principal").unwrap_or_else(|| {
        eprintln!("Missing --principal <keyfile>");
        process::exit(1);
    });
    let agent_path = get_arg(args, "--agent-pubkey").unwrap_or_else(|| {
        eprintln!("Missing --agent-pubkey <keyfile>");
        process::exit(1);
    });
    let scope_str = get_arg(args, "--scope").unwrap_or_else(|| {
        eprintln!("Missing --scope <scopes>");
        process::exit(1);
    });

    let principal = load_keypair(&principal_path);
    let agent_pk = load_public_key(&agent_path);

    let grants: Vec<String> = scope_str.split(',').map(|s| s.trim().to_string()).collect();
    let denies: Vec<String> = get_arg(args, "--deny")
        .map(|d| d.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();

    let scope = if denies.is_empty() {
        ScopeExpr::new(grants)
    } else {
        ScopeExpr::with_deny(grants, denies)
    };

    let lifetime: u64 = get_arg(args, "--lifetime")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3600);
    let max_depth: u8 = get_arg(args, "--max-depth")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let now = maat::types::now().unwrap();

    let mut builder = Delegation::builder(agent_pk, scope)
        .principal(principal.public_key.clone())
        .not_before(now)
        .not_after(now + lifetime)
        .max_depth(max_depth);

    // Optional constraints
    let mut constraints = Vec::new();
    if let Some(max_val) = get_arg(args, "--max-value") {
        let amount: u64 = max_val.parse().unwrap_or_else(|_| {
            eprintln!("Invalid --max-value");
            process::exit(1);
        });
        let currency = get_arg(args, "--currency").unwrap_or_else(|| "USD".into());
        constraints.push(Constraint::MaxValue { currency, amount, decimals: 2 });
    }
    if !constraints.is_empty() {
        builder = builder.constraints(constraints);
    }

    let delegation = builder.build(&principal).unwrap_or_else(|e| {
        eprintln!("Error building delegation: {}", e);
        process::exit(1);
    });

    let json = serde_json::to_string_pretty(&delegation).unwrap();

    if let Some(output_path) = get_arg(args, "--output") {
        fs::write(&output_path, &json).unwrap_or_else(|e| {
            eprintln!("Error writing to {}: {}", output_path, e);
            process::exit(1);
        });
        eprintln!("Delegation written to {}", output_path);
    } else {
        println!("{}", json);
    }

    eprintln!("Delegation ID: {}", delegation.id.to_base64());
    eprintln!("Expires: {} seconds from now", lifetime);
}

fn verify(args: &[String]) {
    let path = args.get(2).unwrap_or_else(|| {
        eprintln!("Usage: maat verify <file.json>");
        process::exit(1);
    });

    let data = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("Error reading {}: {}", path, e);
        process::exit(1);
    });

    // Try to determine the type
    let value: serde_json::Value = serde_json::from_str(&data).unwrap_or_else(|e| {
        eprintln!("Error parsing JSON: {}", e);
        process::exit(1);
    });

    let obj_type = value.get("type").and_then(|v| v.as_u64()).unwrap_or(0);

    match obj_type {
        1 => {
            let d: Delegation = serde_json::from_str(&data).unwrap_or_else(|e| {
                eprintln!("Error parsing delegation: {}", e);
                process::exit(1);
            });
            match d.verify_signature() {
                Ok(()) => {
                    eprintln!("VALID — Delegation signature verified.");
                    eprintln!("  ID: {}", d.id.to_base64());
                    eprintln!("  Scope grants: {:?}", d.scope.grant);
                    let now = maat::types::now().unwrap();
                    if now < d.not_before {
                        eprintln!("  WARNING: Not yet active.");
                    } else if now > d.not_after {
                        eprintln!("  WARNING: Expired.");
                    } else {
                        eprintln!("  Temporally valid.");
                    }
                }
                Err(e) => {
                    eprintln!("INVALID — {}", e);
                    process::exit(1);
                }
            }
        }
        2 => {
            let a: Anchor = serde_json::from_str(&data).unwrap_or_else(|e| {
                eprintln!("Error parsing anchor: {}", e);
                process::exit(1);
            });
            match a.verify_signature() {
                Ok(()) => {
                    eprintln!("VALID — Anchor signature verified.");
                    eprintln!("  ID: {}", a.id.to_base64());
                    eprintln!("  State entries: {}", a.state_entries.len());
                    let now = maat::types::now().unwrap();
                    if a.is_fresh_at(now) {
                        eprintln!("  Fresh.");
                    } else {
                        eprintln!("  WARNING: Stale.");
                    }
                }
                Err(e) => {
                    eprintln!("INVALID — {}", e);
                    process::exit(1);
                }
            }
        }
        3 => {
            let r: Receipt = serde_json::from_str(&data).unwrap_or_else(|e| {
                eprintln!("Error parsing receipt: {}", e);
                process::exit(1);
            });
            match r.verify_signature() {
                Ok(()) => {
                    eprintln!("VALID — Receipt signature verified.");
                    eprintln!("  ID: {}", r.id.to_base64());
                    let outcome = match r.outcome {
                        maat::Outcome::Success => "success",
                        maat::Outcome::Failure => "failure",
                        maat::Outcome::Partial => "partial",
                    };
                    eprintln!("  Outcome: {}", outcome);
                    eprintln!("  Chain length: {}", r.delegation_chain.len());
                }
                Err(e) => {
                    eprintln!("INVALID — {}", e);
                    process::exit(1);
                }
            }
        }
        4 => {
            let r: Revocation = serde_json::from_str(&data).unwrap_or_else(|e| {
                eprintln!("Error parsing revocation: {}", e);
                process::exit(1);
            });
            match r.verify_signature() {
                Ok(()) => {
                    eprintln!("VALID — Revocation signature verified.");
                    eprintln!("  Delegation ID: {}", r.delegation_id.to_base64());
                }
                Err(e) => {
                    eprintln!("INVALID — {}", e);
                    process::exit(1);
                }
            }
        }
        _ => {
            eprintln!("Unknown object type: {}. Expected 1 (delegation), 2 (anchor), 3 (receipt), or 4 (revocation).", obj_type);
            process::exit(1);
        }
    }
}

fn inspect(args: &[String]) {
    let path = args.get(2).unwrap_or_else(|| {
        eprintln!("Usage: maat inspect <file.json>");
        process::exit(1);
    });

    let data = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("Error reading {}: {}", path, e);
        process::exit(1);
    });

    // Pretty-print the JSON
    let value: serde_json::Value = serde_json::from_str(&data).unwrap_or_else(|e| {
        eprintln!("Error parsing JSON: {}", e);
        process::exit(1);
    });

    println!("{}", serde_json::to_string_pretty(&value).unwrap());
}

fn revoke(args: &[String]) {
    let principal_path = get_arg(args, "--principal").unwrap_or_else(|| {
        eprintln!("Missing --principal <keyfile>");
        process::exit(1);
    });
    let deleg_id_b64 = get_arg(args, "--delegation-id").unwrap_or_else(|| {
        eprintln!("Missing --delegation-id <b64>");
        process::exit(1);
    });
    let reason_str = get_arg(args, "--reason").unwrap_or_else(|| "voluntary".into());

    let principal = load_keypair(&principal_path);
    let id_bytes = URL_SAFE_NO_PAD.decode(&deleg_id_b64).unwrap_or_else(|e| {
        eprintln!("Invalid delegation ID: {}", e);
        process::exit(1);
    });
    let id_arr: [u8; 32] = id_bytes.try_into().unwrap_or_else(|_| {
        eprintln!("Delegation ID must be 32 bytes");
        process::exit(1);
    });

    let reason = match reason_str.as_str() {
        "voluntary" => RevocationReason::Voluntary,
        "key_compromise" => RevocationReason::KeyCompromise,
        "policy_change" => RevocationReason::PolicyChange,
        _ => {
            eprintln!("Unknown reason: {}. Use: voluntary, key_compromise, policy_change", reason_str);
            process::exit(1);
        }
    };

    let rev = Revocation::new(&principal, ObjectId(id_arr), reason).unwrap_or_else(|e| {
        eprintln!("Error creating revocation: {}", e);
        process::exit(1);
    });

    let json = serde_json::to_string_pretty(&rev).unwrap();

    if let Some(output_path) = get_arg(args, "--output") {
        fs::write(&output_path, &json).unwrap_or_else(|e| {
            eprintln!("Error writing to {}: {}", output_path, e);
            process::exit(1);
        });
        eprintln!("Revocation written to {}", output_path);
    } else {
        println!("{}", json);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() < 2 || has_flag(&args, "--help") || has_flag(&args, "-h") {
        usage();
        process::exit(if args.len() < 2 { 1 } else { 0 });
    }

    match args[1].as_str() {
        "keygen" => keygen(&args),
        "delegate" => delegate(&args),
        "verify" => verify(&args),
        "inspect" => inspect(&args),
        "revoke" => revoke(&args),
        other => {
            eprintln!("Unknown command: {}", other);
            usage();
            process::exit(1);
        }
    }
}
