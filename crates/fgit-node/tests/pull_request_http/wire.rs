//! Pure HTTP/TCP wire client and credential-table helpers shared between
//! integration tests and focused lib tests without pulling in unused fixtures.

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use fgit_crypto::sha256_digest;
use fgit_node::OneNode;
use fgit_types::PrincipalId;

#[must_use]
pub fn header(node: &OneNode) -> String {
    format!(
        "frankengit-http-credentials-v1 {} {} {}\n",
        node.tenant_id(),
        node.repository_id(),
        node.repository_incarnation_id()
    )
}

#[must_use]
pub fn row(token: char, principal: PrincipalId, scopes: &str) -> String {
    let token = token.to_string().repeat(64);
    let digest: String = sha256_digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{digest} {principal} {scopes}\n")
}

pub fn replace(path: &Path, text: &str) {
    let next = path.with_extension("next");
    fs::write(&next, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&next, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::rename(next, path).unwrap();
}

#[derive(Clone)]
pub struct Endpoint {
    pub address: SocketAddr,
    pub route: String,
}

#[must_use]
pub fn connection(endpoint: &Endpoint) -> TcpStream {
    let socket = TcpStream::connect(endpoint.address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    socket
}

#[must_use]
pub fn request(
    endpoint: &Endpoint,
    method: &str,
    suffix: &str,
    token: char,
    headers: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut bytes = format!(
        "{method} {}{suffix} HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {}\r\n{headers}\r\n",
        endpoint.route,
        token.to_string().repeat(64)
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reply {
    pub status: u16,
    pub body: String,
    pub raw: String,
}

#[must_use]
pub fn exchange(endpoint: &Endpoint, bytes: &[u8], half_close: bool) -> Reply {
    let mut socket = connection(endpoint);
    socket.write_all(bytes).unwrap();
    if half_close {
        socket.shutdown(Shutdown::Write).unwrap();
    }
    let mut response = Vec::new();
    (&mut socket)
        .take(2 * 1024 * 1024)
        .read_to_end(&mut response)
        .unwrap();
    let raw = String::from_utf8(response).unwrap();
    assert_eq!(raw.matches("HTTP/1.1 ").count(), 1, "{raw}");
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(length, body.len());
    Reply {
        status,
        body: body.to_owned(),
        raw,
    }
}

#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .copied()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

pub fn status(reply: &Reply, expected: u16) {
    assert_eq!(reply.status, expected, "{}", reply.raw);
}
