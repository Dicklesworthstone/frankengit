#![forbid(unsafe_code)]
//! Standalone `fgit-authorityd` clustered authority replica daemon and wire
//! probe CLI.
//!
//! Daemon mode:
//!   fgit-authorityd --node-id <u64> --listen <ip:port> --data-dir <path>
//!     --peers <id=ip:port,...> [--instance-id <u64>] [--stop-file <path>]
//!
//! Wire-client subcommands (using `ClusteredAuthorityStore` directly):
//!   fgit-authorityd status --peers <id=ip:port,...> [--instance-id <u64>]
//!   fgit-authorityd cas-init --peers <id=ip:port,...> [--instance-id <u64>] --key <k> --body <s>
//!   fgit-authorityd cas-step --peers <id=ip:port,...> [--instance-id <u64>] --key <k>
//!     --expected-token <hex> --generation <u64> --body <s>
//!   fgit-authorityd read-head --peers <id=ip:port,...> [--instance-id <u64>] --key <k>

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use fgit_authority::{
    AuthorityStore, AuthorityVersionToken, CasOutcome, HeadInit, HeadKey, HeadRead,
    StoreInstanceId, VERSION_TOKEN_BYTES,
};
use fgit_authorityd::{
    AuthoritydNode, ClusterError, ClusteredAuthorityStore, ClusteredClientConfig, NodeConfig,
    PeerEndpoint,
};
use fgit_types::HeadGeneration;

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  \
         fgit-authorityd --node-id <u64> --listen <ip:port> --data-dir <path> --peers <id=ip:port,...> [--instance-id <u64>] [--stop-file <path>]\n  \
         fgit-authorityd status --peers <id=ip:port,...> [--instance-id <u64>]\n  \
         fgit-authorityd cas-init --peers <id=ip:port,...> [--instance-id <u64>] --key <k> --body <s>\n  \
         fgit-authorityd cas-step --peers <id=ip:port,...> [--instance-id <u64>] --key <k> --expected-token <hex> --generation <u64> --body <s>\n  \
         fgit-authorityd read-head --peers <id=ip:port,...> [--instance-id <u64>] --key <k>"
    );
    ExitCode::from(2)
}

fn parse_peers(raw: &str) -> Result<Vec<PeerEndpoint>, String> {
    let mut out = Vec::new();
    for item in raw.split(',').filter(|s| !s.trim().is_empty()) {
        let (id_str, addr_str) = item
            .split_once('=')
            .ok_or_else(|| format!("invalid peer entry {item:?}, expected id=ip:port"))?;
        let node_id = id_str
            .parse::<u64>()
            .map_err(|_| format!("invalid peer node id {id_str:?}"))?;
        let addr = addr_str
            .parse::<SocketAddr>()
            .map_err(|_| format!("invalid peer socket address {addr_str:?}"))?;
        out.push(PeerEndpoint { node_id, addr });
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_token(raw: &str) -> Result<AuthorityVersionToken, String> {
    if raw.len() != VERSION_TOKEN_BYTES * 2 {
        return Err(format!(
            "token hex length {} != {}",
            raw.len(),
            VERSION_TOKEN_BYTES * 2
        ));
    }
    let mut bytes = [0_u8; VERSION_TOKEN_BYTES];
    let src = raw.as_bytes();
    for (i, slot) in bytes.iter_mut().enumerate() {
        let hi = hex_nibble(src[i * 2])?;
        let lo = hex_nibble(src[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(AuthorityVersionToken::from_opaque_bytes(bytes))
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x}")),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn run_client_subcommand(sub: &str, args: &[String]) -> ExitCode {
    let mut instance_id: u64 = 1;
    let mut peers: Vec<PeerEndpoint> = Vec::new();
    let mut key_str: Option<String> = None;
    let mut body_str: Option<String> = None;
    let mut expected_hex: Option<String> = None;
    let mut generation_raw: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let Some(val) = args.get(i) else {
            return usage();
        };
        i += 1;
        match flag {
            "--instance-id" => {
                let Ok(v) = val.parse::<u64>() else {
                    return usage();
                };
                instance_id = v;
            }
            "--peers" => match parse_peers(val) {
                Ok(p) => peers = p,
                Err(e) => {
                    eprintln!("fgit-authorityd: {e}");
                    return ExitCode::from(2);
                }
            },
            "--key" => key_str = Some(val.clone()),
            "--body" => body_str = Some(val.clone()),
            "--expected-token" => expected_hex = Some(val.clone()),
            "--generation" => {
                let Ok(v) = val.parse::<u64>() else {
                    return usage();
                };
                generation_raw = Some(v);
            }
            _ => return usage(),
        }
    }

    if peers.is_empty() {
        return usage();
    }
    let mut cfg = ClusteredClientConfig::new(StoreInstanceId::from_raw(instance_id), peers.clone());
    cfg.rpc_timeout = Duration::from_secs(2);
    cfg.max_failover_attempts = 20;
    let client = ClusteredAuthorityStore::new(cfg);

    match sub {
        "status" => {
            let mut node_entries = Vec::new();
            let mut leader_id: Option<u64> = None;
            let mut max_term: u64 = 0;
            for p in &peers {
                match client.node_status(p.node_id) {
                    Ok(st) => {
                        if st.role_code == 2 && st.term >= max_term {
                            max_term = st.term;
                            leader_id = Some(st.node_id);
                        }
                        let lid_json = st
                            .leader_id
                            .map_or_else(|| "null".to_owned(), |v| v.to_string());
                        node_entries.push(format!(
                            "{{\"node_id\":{},\"reachable\":true,\"term\":{},\"role_code\":{},\"leader_id\":{},\"commit_index\":{},\"last_log_index\":{},\"last_applied\":{},\"epoch\":\"{}\",\"highest_acked_head_generation\":{}}}",
                            st.node_id,
                            st.term,
                            st.role_code,
                            lid_json,
                            st.commit_index,
                            st.last_log_index,
                            st.last_applied,
                            st.last_epoch.as_str(),
                            st.highest_acked_head_generation
                        ));
                    }
                    Err(_) => {
                        node_entries
                            .push(format!("{{\"node_id\":{},\"reachable\":false}}", p.node_id));
                    }
                }
            }
            let lid_json = leader_id.map_or_else(|| "null".to_owned(), |v| v.to_string());
            println!(
                "{{\"type\":\"authorityd_status\",\"leader_id\":{},\"term\":{},\"nodes\":[{}]}}",
                lid_json,
                max_term,
                node_entries.join(",")
            );
            let _ = std::io::stdout().flush();
            ExitCode::SUCCESS
        }
        "cas-init" => {
            let (Some(k), Some(b)) = (key_str, body_str) else {
                return usage();
            };
            let Ok(head_key) = HeadKey::new(k.into_bytes()) else {
                eprintln!("fgit-authorityd: invalid head key");
                return ExitCode::from(2);
            };
            match AuthorityStore::initialize_head(
                &client,
                &head_key,
                HeadGeneration::FIRST,
                b.as_bytes(),
            ) {
                Ok(HeadInit::Created(rc)) => {
                    println!(
                        "{{\"status\":\"created\",\"generation\":{},\"token\":\"{}\",\"body\":\"{}\"}}",
                        rc.generation().get(),
                        hex_encode(&rc.token().to_opaque_bytes()),
                        json_escape(&String::from_utf8_lossy(rc.body()))
                    );
                    let _ = std::io::stdout().flush();
                    ExitCode::SUCCESS
                }
                Ok(HeadInit::IdenticalRetry(rc)) => {
                    println!(
                        "{{\"status\":\"identical_retry\",\"generation\":{},\"token\":\"{}\",\"body\":\"{}\"}}",
                        rc.generation().get(),
                        hex_encode(&rc.token().to_opaque_bytes()),
                        json_escape(&String::from_utf8_lossy(rc.body()))
                    );
                    let _ = std::io::stdout().flush();
                    ExitCode::SUCCESS
                }
                Ok(HeadInit::Conflict) => {
                    println!("{{\"status\":\"conflict\"}}");
                    let _ = std::io::stdout().flush();
                    ExitCode::from(3)
                }
                Err(e) => {
                    eprintln!("fgit-authorityd cas-init failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "cas-step" => {
            let (Some(k), Some(exp_hex), Some(gen_u64), Some(b)) =
                (key_str, expected_hex, generation_raw, body_str)
            else {
                return usage();
            };
            let Ok(head_key) = HeadKey::new(k.into_bytes()) else {
                eprintln!("fgit-authorityd: invalid head key");
                return ExitCode::from(2);
            };
            let expected = match hex_decode_token(&exp_hex) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("fgit-authorityd: {e}");
                    return ExitCode::from(2);
                }
            };
            let Ok(generation) = HeadGeneration::try_new(gen_u64) else {
                eprintln!("fgit-authorityd: zero generation");
                return ExitCode::from(2);
            };
            match AuthorityStore::compare_exchange_head(
                &client,
                &head_key,
                expected,
                generation,
                b.as_bytes(),
            ) {
                Ok(CasOutcome::Committed(rc)) => {
                    println!(
                        "{{\"status\":\"committed\",\"generation\":{},\"token\":\"{}\",\"body\":\"{}\"}}",
                        rc.generation().get(),
                        hex_encode(&rc.token().to_opaque_bytes()),
                        json_escape(&String::from_utf8_lossy(rc.body()))
                    );
                    let _ = std::io::stdout().flush();
                    ExitCode::SUCCESS
                }
                Ok(CasOutcome::PredecessorMismatch) => {
                    println!("{{\"status\":\"predecessor_mismatch\"}}");
                    let _ = std::io::stdout().flush();
                    ExitCode::from(3)
                }
                Err(e) => {
                    eprintln!("fgit-authorityd cas-step failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "read-head" => {
            let Some(k) = key_str else {
                return usage();
            };
            let Ok(head_key) = HeadKey::new(k.into_bytes()) else {
                eprintln!("fgit-authorityd: invalid head key");
                return ExitCode::from(2);
            };
            match client.read_head_checked(&head_key) {
                Ok(HeadRead::Present(rc)) => {
                    println!(
                        "{{\"status\":\"present\",\"generation\":{},\"token\":\"{}\",\"body\":\"{}\"}}",
                        rc.generation().get(),
                        hex_encode(&rc.token().to_opaque_bytes()),
                        json_escape(&String::from_utf8_lossy(rc.body()))
                    );
                    let _ = std::io::stdout().flush();
                    ExitCode::SUCCESS
                }
                Ok(HeadRead::Absent) => {
                    println!("{{\"status\":\"absent\"}}");
                    let _ = std::io::stdout().flush();
                    ExitCode::SUCCESS
                }
                Err(ClusterError::HigherAcknowledgedRootUnresolved {
                    acknowledged,
                    observable,
                    ..
                }) => {
                    println!(
                        "{{\"status\":\"higher_acknowledged_root_unresolved\",\"acknowledged\":{},\"observable\":{}}}",
                        acknowledged.get(),
                        observable
                    );
                    let _ = std::io::stdout().flush();
                    ExitCode::from(4)
                }
                Err(e) => {
                    eprintln!("fgit-authorityd read-head failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        return usage();
    }
    if matches!(
        args[0].as_str(),
        "status" | "cas-init" | "cas-step" | "read-head"
    ) {
        return run_client_subcommand(&args[0], &args[1..]);
    }

    let mut node_id: Option<u64> = None;
    let mut instance_id: u64 = 1;
    let mut listen_addr: Option<SocketAddr> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut peers: Vec<PeerEndpoint> = Vec::new();
    let mut stop_file: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let Some(val) = args.get(i) else {
            return usage();
        };
        i += 1;
        match flag {
            "--node-id" => {
                let Ok(v) = val.parse::<u64>() else {
                    return usage();
                };
                node_id = Some(v);
            }
            "--instance-id" => {
                let Ok(v) = val.parse::<u64>() else {
                    return usage();
                };
                instance_id = v;
            }
            "--listen" => {
                let Ok(addr) = val.parse::<SocketAddr>() else {
                    return usage();
                };
                listen_addr = Some(addr);
            }
            "--data-dir" => data_dir = Some(PathBuf::from(val)),
            "--peers" => match parse_peers(val) {
                Ok(p) => peers = p,
                Err(e) => {
                    eprintln!("fgit-authorityd: {e}");
                    return ExitCode::from(2);
                }
            },
            "--stop-file" => stop_file = Some(PathBuf::from(val)),
            _ => return usage(),
        }
    }

    let (Some(node_id), Some(listen_addr), Some(data_dir)) = (node_id, listen_addr, data_dir)
    else {
        return usage();
    };

    let cfg = NodeConfig::new(
        node_id,
        StoreInstanceId::from_raw(instance_id),
        listen_addr,
        data_dir,
        peers,
    );
    let node = match AuthoritydNode::start(cfg) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("fgit-authorityd: startup failed: {e}");
            return ExitCode::from(1);
        }
    };

    println!(
        "{{\"type\":\"authorityd_listening\",\"schema_version\":1,\"node_id\":{},\"instance_id\":{},\"listen\":\"{}\"}}",
        node_id,
        instance_id,
        node.local_addr()
    );
    let _ = std::io::stdout().flush();

    loop {
        if node.is_stopping() {
            break;
        }
        if let Some(ref sf) = stop_file
            && sf.exists()
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    let final_status = node.status();
    node.shutdown();
    println!(
        "{{\"type\":\"authorityd_drained\",\"schema_version\":1,\"node_id\":{},\"term\":{},\"commit_index\":{},\"last_applied\":{}}}",
        final_status.node_id,
        final_status.term,
        final_status.commit_index,
        final_status.last_applied
    );
    let _ = std::io::stdout().flush();
    ExitCode::SUCCESS
}
