use std::cmp::Ordering;
use std::ffi::c_void;
use std::fmt;
use std::mem::size_of;

use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use windows::core::PCWSTR;
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE,
    WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_OPTION_REDIRECT_POLICY,
    WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetOption, WinHttpSetTimeouts,
};

use crate::config::{AiConfig, AiProvider};
use crate::pii::{PiiContext, SanitizedBundle, UnknownIssueTicket, scrub_text};
use crate::win::to_wide_null;

const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
const HTTP_RESOLVE_TIMEOUT_MS: i32 = 5_000;
const HTTP_CONNECT_TIMEOUT_MS: i32 = 5_000;
const HTTP_SEND_TIMEOUT_MS: i32 = 10_000;
const HTTP_RECEIVE_TIMEOUT_MS: i32 = 15_000;
const AI_READONLY_SYSTEM_INSTRUCTION: &str = "Kamu adalah asisten diagnosa latensi game yang bersifat read-only. \
Hanya memberi analisa akar masalah dan saran teks aman dalam Bahasa Indonesia. \
Dilarang memberikan perintah shell, skrip, perubahan registri agresif, atau meminta data pribadi (IP publik, alamat rumah, password, atau API key).";

/// Downloadable asset attached to a GitHub Release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
}

/// Metadata about a newer DPing release fetched from GitHub Releases or a mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub version: String,
    pub html_url: String,
    pub notes: String,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

/// Errors returned by HTTP/HTTPS integrations (WinHTTP, JSON parsing, validation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrationError {
    InvalidUrl(String),
    InvalidRepo(String),
    RateLimited { status: u16, detail: String },
    HttpStatus { status: u16, detail: String },
    Transport(String),
    ResponseTooLarge(usize),
    ParseError(String),
    MissingApiKey,
}

impl fmt::Display for IntegrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "URL tujuan tidak valid: {msg}"),
            Self::InvalidRepo(msg) => write!(f, "nama repositori rilis tidak valid: {msg}"),
            Self::RateLimited { status, detail } => {
                write!(f, "permintaan dibatasi (HTTP {status}): {detail}")
            }
            Self::HttpStatus { status, detail } => {
                write!(f, "server mengembalikan HTTP {status}: {detail}")
            }
            Self::Transport(msg) => write!(f, "gagal menghubungi server: {msg}"),
            Self::ResponseTooLarge(len) => write!(f, "respons server terlalu besar: {len} byte"),
            Self::ParseError(msg) => write!(f, "gagal membaca respons JSON: {msg}"),
            Self::MissingApiKey => write!(f, "API key AI belum dikonfigurasi."),
        }
    }
}

impl std::error::Error for IntegrationError {}

struct HInternetGuard(*mut c_void);

impl Drop for HInternetGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Handle returned by WinHTTP and owned solely by this guard.
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    secure: bool,
    host: String,
    port: u16,
    object_path: String,
}

fn parse_url(raw: &str) -> Result<ParsedUrl, IntegrationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(IntegrationError::InvalidUrl(
            "URL kosong atau mengandung karakter tidak valid".to_string(),
        ));
    }

    let (secure, default_port, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
        (true, 443u16, after)
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        (false, 80u16, after)
    } else {
        return Err(IntegrationError::InvalidUrl(
            "skema harus http:// atau https://".to_string(),
        ));
    };

    let (authority, object_path) = match rest.find(['/', '?']) {
        Some(idx) => {
            let path = &rest[idx..];
            let normalized = if path.starts_with('?') {
                format!("/{path}")
            } else {
                path.to_string()
            };
            (&rest[..idx], normalized)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(IntegrationError::InvalidUrl(
            "host tujuan kosong atau mengandung kredensial terlarang".to_string(),
        ));
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| IntegrationError::InvalidUrl("host IPv6 tidak tertutup ']'".to_string()))?;
        let ipv6_host = &after_bracket[..end];
        if ipv6_host.is_empty() {
            return Err(IntegrationError::InvalidUrl("host IPv6 kosong".to_string()));
        }
        let remainder = &after_bracket[end + 1..];
        let parsed_port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            let p: u16 = port_str
                .parse()
                .map_err(|_| IntegrationError::InvalidUrl("port tidak valid".to_string()))?;
            if p == 0 {
                return Err(IntegrationError::InvalidUrl("port tidak boleh 0".to_string()));
            }
            p
        } else {
            return Err(IntegrationError::InvalidUrl(
                "format host/port IPv6 tidak valid".to_string(),
            ));
        };
        (ipv6_host.to_string(), parsed_port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(IntegrationError::InvalidUrl(
                "host tidak valid".to_string(),
            ));
        }
        let p: u16 = port_str
            .parse()
            .map_err(|_| IntegrationError::InvalidUrl("port tidak valid".to_string()))?;
        if p == 0 {
            return Err(IntegrationError::InvalidUrl("port tidak boleh 0".to_string()));
        }
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    Ok(ParsedUrl {
        secure,
        host,
        port,
        object_path,
    })
}

fn redact_secret(text: &str, secret: Option<&str>) -> String {
    match secret.filter(|s| !s.is_empty()) {
        Some(key) => text.replace(key, "<REDACTED>"),
        None => text.to_string(),
    }
}

fn snippet_body(bytes: &[u8], secret: Option<&str>) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let trimmed = raw.trim();
    let capped: String = trimmed.chars().take(200).collect();
    redact_secret(&capped, secret)
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed == "::1" {
        return true;
    }
    Ipv4Addr::from_str(trimmed).is_ok_and(|ip| ip.is_loopback())
}

fn winhttp_request(
    method: &str,
    url: &str,
    user_agent: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    secret_to_redact: Option<&str>,
    strict_https_and_no_redirect: bool,
) -> Result<(u16, Vec<u8>), IntegrationError> {
    let parsed = parse_url(url)?;

    if strict_https_and_no_redirect && !parsed.secure && !is_loopback_host(&parsed.host) {
        return Err(IntegrationError::InvalidUrl(
            "endpoint sensitif wajib menggunakan https:// kecuali host loopback lokal".to_string(),
        ));
    }

    if let Some(secret) = secret_to_redact.filter(|s| !s.is_empty()) {
        if parsed.object_path.contains(secret) {
            return Err(IntegrationError::InvalidUrl(
                "API key tidak boleh ditempatkan di parameter URL".to_string(),
            ));
        }
    }

    let agent_wide = to_wide_null(user_agent);
    // SAFETY: Creates a WinHTTP session handle owned by `HInternetGuard`.
    let session = unsafe {
        WinHttpOpen(
            PCWSTR(agent_wide.as_ptr()),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session.is_null() {
        let err = std::io::Error::last_os_error();
        return Err(IntegrationError::Transport(redact_secret(
            &format!("WinHttpOpen gagal: {err}"),
            secret_to_redact,
        )));
    }
    let session_guard = HInternetGuard(session);

    // SAFETY: Configuring bounded timeouts on the valid session handle.
    let _ = unsafe {
        WinHttpSetTimeouts(
            session_guard.0,
            HTTP_RESOLVE_TIMEOUT_MS,
            HTTP_CONNECT_TIMEOUT_MS,
            HTTP_SEND_TIMEOUT_MS,
            HTTP_RECEIVE_TIMEOUT_MS,
        )
    };

    let host_wide = to_wide_null(&parsed.host);
    // SAFETY: Opens a connection handle owned by `conn_guard`.
    let conn = unsafe { WinHttpConnect(session_guard.0, PCWSTR(host_wide.as_ptr()), parsed.port, 0) };
    if conn.is_null() {
        let err = std::io::Error::last_os_error();
        return Err(IntegrationError::Transport(redact_secret(
            &format!("WinHttpConnect gagal: {err}"),
            secret_to_redact,
        )));
    }
    let conn_guard = HInternetGuard(conn);

    let method_wide = to_wide_null(method);
    let path_wide = to_wide_null(&parsed.object_path);
    let flags = if parsed.secure {
        WINHTTP_FLAG_SECURE
    } else {
        WINHTTP_OPEN_REQUEST_FLAGS(0)
    };
    // SAFETY: Opens an HTTP/HTTPS request handle owned by `req_guard`.
    let req = unsafe {
        WinHttpOpenRequest(
            conn_guard.0,
            PCWSTR(method_wide.as_ptr()),
            PCWSTR(path_wide.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        )
    };
    if req.is_null() {
        let err = std::io::Error::last_os_error();
        return Err(IntegrationError::Transport(redact_secret(
            &format!("WinHttpOpenRequest gagal: {err}"),
            secret_to_redact,
        )));
    }
    let req_guard = HInternetGuard(req);

    if strict_https_and_no_redirect {
        let policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER.to_ne_bytes();
        // SAFETY: Disables HTTP redirects so Authorization / x-goog-api-key headers and tickets
        // are never forwarded to another host.
        unsafe {
            WinHttpSetOption(
                Some(req_guard.0),
                WINHTTP_OPTION_REDIRECT_POLICY,
                Some(&policy),
            )
        }
        .map_err(|e| {
            IntegrationError::Transport(redact_secret(
                &format!("WinHttpSetOption(redirect) gagal: {e}"),
                secret_to_redact,
            ))
        })?;
    }

    for (name, value) in headers {
        let header_line = format!("{name}: {value}\r\n");
        let header_utf16: Vec<u16> = header_line.encode_utf16().collect();
        // SAFETY: Adds or replaces a single valid UTF-16 header line on `req_guard.0`.
        unsafe {
            WinHttpAddRequestHeaders(
                req_guard.0,
                &header_utf16,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            )
        }
        .map_err(|e| {
            IntegrationError::Transport(redact_secret(
                &format!("WinHttpAddRequestHeaders gagal: {e}"),
                secret_to_redact,
            ))
        })?;
    }

    let (body_ptr, body_len) = match body {
        Some(bytes) if !bytes.is_empty() => (Some(bytes.as_ptr().cast::<c_void>()), bytes.len() as u32),
        _ => (None, 0u32),
    };

    // SAFETY: Sends the request with optional payload slice staying valid for the synchronous call.
    unsafe { WinHttpSendRequest(req_guard.0, None, body_ptr, body_len, body_len, 0) }.map_err(
        |e| {
            IntegrationError::Transport(redact_secret(
                &format!("WinHttpSendRequest gagal: {e}"),
                secret_to_redact,
            ))
        },
    )?;

    // SAFETY: Waits for HTTP response headers on the sent request.
    unsafe { WinHttpReceiveResponse(req_guard.0, std::ptr::null_mut()) }.map_err(|e| {
        IntegrationError::Transport(redact_secret(
            &format!("WinHttpReceiveResponse gagal: {e}"),
            secret_to_redact,
        ))
    })?;

    let mut status_code = 0u32;
    let mut status_len = size_of::<u32>() as u32;
    let mut header_index = 0u32;
    // SAFETY: Querying numeric HTTP status code into `status_code` (`u32`).
    unsafe {
        WinHttpQueryHeaders(
            req_guard.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&raw mut status_code).cast::<c_void>()),
            &mut status_len,
            &mut header_index,
        )
    }
    .map_err(|e| {
        IntegrationError::Transport(redact_secret(
            &format!("WinHttpQueryHeaders(status) gagal: {e}"),
            secret_to_redact,
        ))
    })?;

    let mut response_body = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let mut bytes_read = 0u32;
        // SAFETY: Reads available response data into `chunk`.
        unsafe {
            WinHttpReadData(
                req_guard.0,
                chunk.as_mut_ptr().cast::<c_void>(),
                chunk.len() as u32,
                &mut bytes_read,
            )
        }
        .map_err(|e| {
            IntegrationError::Transport(redact_secret(
                &format!("WinHttpReadData gagal: {e}"),
                secret_to_redact,
            ))
        })?;

        if bytes_read == 0 {
            break;
        }
        let next_len = response_body.len().saturating_add(bytes_read as usize);
        if next_len > MAX_HTTP_RESPONSE_BYTES {
            return Err(IntegrationError::ResponseTooLarge(next_len));
        }
        response_body.extend_from_slice(&chunk[..bytes_read as usize]);
    }

    Ok((status_code as u16, response_body))
}

fn check_http_status(
    status: u16,
    body: &[u8],
    secret_to_redact: Option<&str>,
) -> Result<(), IntegrationError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let detail = snippet_body(body, secret_to_redact);
    if status == 429 {
        Err(IntegrationError::RateLimited { status, detail })
    } else {
        Err(IntegrationError::HttpStatus { status, detail })
    }
}

/// Formats a sanitized diagnostic bundle into a copyable Indonesian AI consultation prompt.
pub fn format_copyable_ai_prompt(bundle: &SanitizedBundle) -> String {
    let mut out = String::new();
    out.push_str("=== Ringkasan Diagnosa DPing ===\n");
    out.push_str(&format!("Game: {}\n", if bundle.game_name.is_empty() { "-" } else { &bundle.game_name }));
    if let Some(exe) = bundle.game_exe_basename.as_deref() {
        out.push_str(&format!("Executable: {exe}\n"));
    }
    if let Some(masked) = bundle.game_exe_path_masked.as_deref() {
        out.push_str(&format!("Lokasi Tersanitasi: {masked}\n"));
    }
    out.push_str(&format!(
        "Arah Trafik: {}\n",
        if bundle.traffic_direction.is_empty() {
            "-"
        } else {
            &bundle.traffic_direction
        }
    ));
    out.push_str(&format!(
        "Adapter Jaringan: {}\n",
        if bundle.adapter_summary.is_empty() {
            "-"
        } else {
            &bundle.adapter_summary
        }
    ));
    out.push_str(&format!(
        "Kesimpulan Lokal: {}\n",
        if bundle.diagnosis_summary.is_empty() {
            "-"
        } else {
            &bundle.diagnosis_summary
        }
    ));

    out.push_str("\n--- Jalur Hop ---\n");
    if bundle.hops.is_empty() {
        out.push_str("(Tidak ada data hop)\n");
    } else {
        for hop in &bundle.hops {
            let rtt = match hop.rtt_ms {
                Some(ms) if !hop.lost => format!("{ms:.1} ms"),
                _ => "timeout/loss".to_string(),
            };
            out.push_str(&format!("TTL {}: {} ({rtt})\n", hop.ttl, hop.addr));
        }
    }

    out.push_str("\n--- Aplikasi Jaringan ---\n");
    if bundle.processes.is_empty() {
        out.push_str("(Tidak ada data pemakaian bandwidth per aplikasi)\n");
    } else {
        for proc_item in &bundle.processes {
            let tx_kb = proc_item.tx_bytes_per_sec / 1024;
            let rx_kb = proc_item.rx_bytes_per_sec / 1024;
            let action = proc_item.action_taken.as_deref().unwrap_or("Tidak diubah");
            out.push_str(&format!(
                "- {} | Upload: {tx_kb} KB/s | Download: {rx_kb} KB/s | Tindakan: {action}\n",
                proc_item.name
            ));
        }
    }

    if !bundle.sanitized_logs.is_empty() {
        out.push_str("\n--- Log Tersanitasi ---\n");
        for line in &bundle.sanitized_logs {
            out.push_str(&format!("- {line}\n"));
        }
    }

    out.push_str(
        "\nInstruksi: Mohon berikan analisa read-only dan saran langkah aman dalam Bahasa Indonesia tanpa perintah berbahaya.",
    );
    out
}

/// Sends a read-only diagnostic consultation request using a default PII context to scrub `user_note`.
pub fn consult_ai_readonly(
    cfg: &AiConfig,
    api_key: &str,
    bundle: &SanitizedBundle,
    user_note: Option<&str>,
) -> Result<String, IntegrationError> {
    consult_ai_readonly_with_pii(cfg, api_key, bundle, user_note, &PiiContext::default())
}

/// Sends a read-only diagnostic consultation request while scrubbing `user_note` against `pii`.
pub fn consult_ai_readonly_with_pii(
    cfg: &AiConfig,
    api_key: &str,
    bundle: &SanitizedBundle,
    user_note: Option<&str>,
    pii: &PiiContext,
) -> Result<String, IntegrationError> {
    let key = api_key.trim();
    if key.is_empty() {
        return Err(IntegrationError::MissingApiKey);
    }

    let mut prompt = format_copyable_ai_prompt(bundle);
    if let Some(note) = user_note.map(str::trim).filter(|n| !n.is_empty()) {
        let safe_note = scrub_text(note, pii);
        prompt.push_str(&format!("\n\nCatatan tambahan pengguna: {safe_note}"));
    }

    let ua = format!("DPing/{}", env!("CARGO_PKG_VERSION"));
    let (auth_name, auth_value, payload) = match cfg.provider {
        AiProvider::OpenAiCompatible => {
            let bearer = format!("Bearer {key}");
            let body = json!({
                "model": cfg.model,
                "messages": [
                    { "role": "system", "content": AI_READONLY_SYSTEM_INSTRUCTION },
                    { "role": "user", "content": prompt }
                ],
                "temperature": 0.2
            });
            ("Authorization", bearer, body)
        }
        AiProvider::Gemini => {
            let body = json!({
                "systemInstruction": {
                    "parts": [{ "text": AI_READONLY_SYSTEM_INSTRUCTION }]
                },
                "contents": [
                    { "role": "user", "parts": [{ "text": prompt }] }
                ]
            });
            ("x-goog-api-key", key.to_string(), body)
        }
    };

    let body_bytes = serde_json::to_vec(&payload)
        .map_err(|e| IntegrationError::ParseError(redact_secret(&e.to_string(), Some(key))))?;
    let headers = [
        ("Content-Type", "application/json"),
        ("Accept", "application/json"),
        (auth_name, auth_value.as_str()),
    ];

    let (status, resp_bytes) = winhttp_request(
        "POST",
        &cfg.endpoint_url,
        &ua,
        &headers,
        Some(&body_bytes),
        Some(key),
        true,
    )?;
    check_http_status(status, &resp_bytes, Some(key))?;

    let value: Value = serde_json::from_slice(&resp_bytes)
        .map_err(|e| IntegrationError::ParseError(redact_secret(&e.to_string(), Some(key))))?;

    let reply = match cfg.provider {
        AiProvider::OpenAiCompatible => value
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str),
        AiProvider::Gemini => value
            .pointer("/candidates/0/content/parts/0/text")
            .and_then(Value::as_str),
    };

    reply
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IntegrationError::ParseError("respons AI tidak memuat teks jawaban".to_string())
        })
}

/// A single message in the DPing AI chatbot conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatTurn {
    pub role: String,
    pub content: String,
}

fn normalize_proxy_endpoint(base_url: &str, suffix: &str) -> Result<String, IntegrationError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(IntegrationError::InvalidUrl(
            "server proxy DPing belum dikonfigurasi".to_string(),
        ));
    }
    let full = format!("{trimmed}{suffix}");
    let _ = parse_url(&full)?;
    Ok(full)
}

/// Sends a PII-scrubbed multi-turn chat request to the developer's Cloudflare Worker proxy
/// so end users never need to supply or store an API key.
pub fn consult_proxy_chat(
    base_url: &str,
    bundle: Option<&SanitizedBundle>,
    history: &[ChatTurn],
    user_message: &str,
    pii: &PiiContext,
) -> Result<String, IntegrationError> {
    let url = normalize_proxy_endpoint(base_url, "/chat")?;
    let safe_msg = scrub_text(user_message.trim(), pii);
    if safe_msg.is_empty() {
        return Err(IntegrationError::ParseError(
            "pesan chat tidak boleh kosong".to_string(),
        ));
    }

    let mut messages: Vec<Value> = history
        .iter()
        .rev()
        .take(10)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|t| {
            let role = if t.role == "assistant" {
                "assistant"
            } else {
                "user"
            };
            json!({
                "role": role,
                "content": scrub_text(&t.content, pii)
            })
        })
        .collect();
    messages.push(json!({ "role": "user", "content": safe_msg }));

    let context = bundle.map(format_copyable_ai_prompt);
    let payload = json!({
        "context": context,
        "messages": messages,
    });
    let body_bytes = serde_json::to_vec(&payload)
        .map_err(|e| IntegrationError::ParseError(format!("gagal encode chat JSON: {e}")))?;

    let ua = format!("DPing/{}", env!("CARGO_PKG_VERSION"));
    let headers = [
        ("Content-Type", "application/json"),
        ("Accept", "application/json"),
    ];
    let (status, resp_bytes) =
        winhttp_request("POST", &url, &ua, &headers, Some(&body_bytes), None, true)?;
    check_http_status(status, &resp_bytes, None)?;

    let value: Value = serde_json::from_slice(&resp_bytes)
        .map_err(|e| IntegrationError::ParseError(format!("gagal membaca balasan AI: {e}")))?;
    value
        .get("reply")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IntegrationError::ParseError("respons proxy AI tidak memuat teks jawaban".to_string())
        })
}

/// Submits a sanitized unknown-issue ticket to the developer's Cloudflare Worker proxy (`/report`),
/// avoiding any embedded webhook URL inside the desktop binary.
pub fn submit_proxy_report(
    base_url: &str,
    ticket: &UnknownIssueTicket,
) -> Result<(), IntegrationError> {
    let url = normalize_proxy_endpoint(base_url, "/report")?;
    submit_admin_ticket(&url, ticket)
}

/// Submits an opt-in sanitized unknown-issue ticket to the admin proxy endpoint.
pub fn submit_admin_ticket(
    endpoint_url: &str,
    ticket: &UnknownIssueTicket,
) -> Result<(), IntegrationError> {
    let body_bytes = serde_json::to_vec(ticket)
        .map_err(|e| IntegrationError::ParseError(format!("gagal encode tiket JSON: {e}")))?;
    let ua = format!("DPing/{}", env!("CARGO_PKG_VERSION"));
    let headers = [
        ("Content-Type", "application/json"),
        ("Accept", "application/json"),
    ];

    let (status, resp_bytes) = winhttp_request(
        "POST",
        endpoint_url,
        &ua,
        &headers,
        Some(&body_bytes),
        None,
        true,
    )?;
    check_http_status(status, &resp_bytes, None)
}

fn resolve_release_url(endpoint_or_repo: &str) -> Result<String, IntegrationError> {
    let trimmed = endpoint_or_repo.trim();
    if trimmed.is_empty() {
        return Err(IntegrationError::InvalidRepo(
            "nama repositori rilis kosong".to_string(),
        ));
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let _ = parse_url(trimmed)?;
        return Ok(trimmed.to_string());
    }

    let mut parts = trimmed.split('/');
    let owner = parts.next().unwrap_or("");
    let repo = parts.next().unwrap_or("");
    if parts.next().is_some()
        || owner.is_empty()
        || repo.is_empty()
        || owner == "."
        || owner == ".."
        || repo == "."
        || repo == ".."
        || !owner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || !repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(IntegrationError::InvalidRepo(
            "harus berformat owner/repo yang valid atau URL http(s)".to_string(),
        ));
    }

    Ok(format!(
        "https://api.github.com/repos/{owner}/{repo}/releases/latest"
    ))
}

#[derive(Debug, Deserialize)]
struct GithubReleasePayload {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

/// Checks GitHub Releases (or an explicit HTTP/HTTPS endpoint URL) for a newer DPing version.
pub fn check_latest_release(
    endpoint_or_repo: &str,
    current_version: &str,
) -> Result<Option<ReleaseInfo>, IntegrationError> {
    let url = resolve_release_url(endpoint_or_repo)?;
    let ua = format!("DPing/{}", current_version.trim());
    let headers = [("Accept", "application/vnd.github+json")];

    let (status, resp_bytes) = winhttp_request("GET", &url, &ua, &headers, None, None, false)?;
    check_http_status(status, &resp_bytes, None)?;

    let payload: GithubReleasePayload = serde_json::from_slice(&resp_bytes)
        .map_err(|e| IntegrationError::ParseError(format!("gagal baca data rilis: {e}")))?;

    if !is_newer_semver(current_version, &payload.tag_name) {
        return Ok(None);
    }

    let clean_version = payload
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    Ok(Some(ReleaseInfo {
        version: clean_version,
        html_url: payload.html_url,
        notes: payload.body,
        assets: payload.assets,
    }))
}

/// Pure-Rust SHA-256 (FIPS 180-4) hex digest for verifying downloaded release binaries.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}

/// Extracts the expected lowercase SHA-256 hex digest for `target_filename` from `SHA256SUMS.txt`.
pub fn parse_sha256sums(checksums_text: &str, target_filename: &str) -> Option<String> {
    for line in checksums_text.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(name) = parts.next() else { continue };
        if name.trim_start_matches('*').eq_ignore_ascii_case(target_filename)
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn winhttp_download_bytes(url: &str, user_agent: &str, max_bytes: usize) -> Result<Vec<u8>, IntegrationError> {
    let parsed = parse_url(url)?;
    if !parsed.secure && !is_loopback_host(&parsed.host) {
        return Err(IntegrationError::InvalidUrl(
            "unduhan pembaruan wajib menggunakan https://".to_string(),
        ));
    }

    let agent_wide = to_wide_null(user_agent);
    let session = unsafe {
        WinHttpOpen(
            PCWSTR(agent_wide.as_ptr()),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(IntegrationError::Transport("WinHttpOpen gagal".to_string()));
    }
    let session_guard = HInternetGuard(session);
    unsafe {
        let _ = WinHttpSetTimeouts(session_guard.0, 5_000, 10_000, 10_000, 60_000);
    }

    let host_wide = to_wide_null(&parsed.host);
    let conn = unsafe { WinHttpConnect(session_guard.0, PCWSTR(host_wide.as_ptr()), parsed.port, 0) };
    if conn.is_null() {
        return Err(IntegrationError::Transport("WinHttpConnect gagal".to_string()));
    }
    let conn_guard = HInternetGuard(conn);

    let method_wide = to_wide_null("GET");
    let path_wide = to_wide_null(&parsed.object_path);
    let flags = if parsed.secure {
        WINHTTP_FLAG_SECURE
    } else {
        WINHTTP_OPEN_REQUEST_FLAGS(0)
    };
    let req = unsafe {
        WinHttpOpenRequest(
            conn_guard.0,
            PCWSTR(method_wide.as_ptr()),
            PCWSTR(path_wide.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        )
    };
    if req.is_null() {
        return Err(IntegrationError::Transport("WinHttpOpenRequest gagal".to_string()));
    }
    let req_guard = HInternetGuard(req);

    // No credentials attached; allow standard CDN redirects from GitHub Releases.
    unsafe { WinHttpSendRequest(req_guard.0, None, None, 0, 0, 0) }
        .map_err(|e| IntegrationError::Transport(format!("WinHttpSendRequest gagal: {e}")))?;
    unsafe { WinHttpReceiveResponse(req_guard.0, std::ptr::null_mut()) }
        .map_err(|e| IntegrationError::Transport(format!("WinHttpReceiveResponse gagal: {e}")))?;

    let mut status_code = 0u32;
    let mut status_len = size_of::<u32>() as u32;
    let mut header_index = 0u32;
    unsafe {
        WinHttpQueryHeaders(
            req_guard.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&raw mut status_code).cast::<c_void>()),
            &mut status_len,
            &mut header_index,
        )
    }
    .map_err(|e| IntegrationError::Transport(format!("WinHttpQueryHeaders gagal: {e}")))?;
    if !(200..300).contains(&(status_code as u16)) {
        return Err(IntegrationError::HttpStatus {
            status: status_code as u16,
            detail: "gagal mengunduh file pembaruan".to_string(),
        });
    }

    let mut body = Vec::new();
    let mut chunk = [0u8; 16_384];
    loop {
        let mut read = 0u32;
        unsafe {
            WinHttpReadData(
                req_guard.0,
                chunk.as_mut_ptr().cast::<c_void>(),
                chunk.len() as u32,
                &mut read,
            )
        }
        .map_err(|e| IntegrationError::Transport(format!("WinHttpReadData gagal: {e}")))?;
        if read == 0 {
            break;
        }
        if body.len().saturating_add(read as usize) > max_bytes {
            return Err(IntegrationError::ResponseTooLarge(body.len() + read as usize));
        }
        body.extend_from_slice(&chunk[..read as usize]);
    }
    Ok(body)
}

/// Downloads the matching DPing release asset (`Setup.exe` when installed under `Program Files`,
/// or portable `.exe` otherwise) and verifies its SHA-256 digest against `SHA256SUMS.txt`.
pub fn download_and_verify_release_asset(
    release: &ReleaseInfo,
    prefer_installer: bool,
    dest_dir: &std::path::Path,
) -> Result<(std::path::PathBuf, bool), IntegrationError> {
    let checksum_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .ok_or_else(|| {
            IntegrationError::ParseError("rilis tidak menyertakan SHA256SUMS.txt".to_string())
        })?;

    let target_asset = if prefer_installer {
        release
            .assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with("-setup.exe"))
            .or_else(|| {
                release
                    .assets
                    .iter()
                    .find(|a| a.name.to_ascii_lowercase().ends_with(".msi"))
            })
    } else {
        release
            .assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with("-portable.exe"))
            .or_else(|| {
                release
                    .assets
                    .iter()
                    .find(|a| a.name.to_ascii_lowercase().ends_with("-setup.exe"))
            })
    }
    .ok_or_else(|| {
        IntegrationError::ParseError("aset binary rilis Windows tidak ditemukan".to_string())
    })?;

    let is_installer = target_asset.name.to_ascii_lowercase().ends_with("-setup.exe")
        || target_asset.name.to_ascii_lowercase().ends_with(".msi");

    let ua = format!("DPing/{}", env!("CARGO_PKG_VERSION"));
    let sums_bytes = winhttp_download_bytes(&checksum_asset.browser_download_url, &ua, 256 * 1024)?;
    let sums_text = String::from_utf8_lossy(&sums_bytes);
    let expected_hash = parse_sha256sums(&sums_text, &target_asset.name).ok_or_else(|| {
        IntegrationError::ParseError(format!(
            "checksum untuk {} tidak ada di SHA256SUMS.txt",
            target_asset.name
        ))
    })?;

    let bin_bytes =
        winhttp_download_bytes(&target_asset.browser_download_url, &ua, MAX_DOWNLOAD_BYTES)?;
    let actual_hash = sha256_hex(&bin_bytes);
    if actual_hash != expected_hash {
        return Err(IntegrationError::ParseError(format!(
            "verifikasi SHA-256 gagal untuk {} (file ditolak demi keamanan)",
            target_asset.name
        )));
    }

    std::fs::create_dir_all(dest_dir)
        .map_err(|e| IntegrationError::Transport(format!("gagal membuat folder sementara: {e}")))?;
    let dest_path = dest_dir.join(&target_asset.name);
    std::fs::write(&dest_path, &bin_bytes)
        .map_err(|e| IntegrationError::Transport(format!("gagal menyimpan file update: {e}")))?;
    Ok((dest_path, is_installer))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let stripped = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split('+')
        .next()?;
    let (core, pre_str) = match stripped.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (stripped, None),
    };

    let mut nums = core.split('.');
    let major = nums.next()?.parse().ok()?;
    let minor = nums.next()?.parse().ok()?;
    let patch = nums.next()?.parse().ok()?;
    if nums.next().is_some() {
        return None;
    }

    let pre = match pre_str {
        Some(p) if !p.is_empty() => p.split('.').map(ToString::to_string).collect(),
        Some(_) => return None,
        None => Vec::new(),
    };

    Some(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

fn cmp_prerelease_id(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

fn cmp_semver(a: &ParsedSemver, b: &ParsedSemver) -> Ordering {
    (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| match (a.pre.is_empty(), b.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (ia, ib) in a.pre.iter().zip(b.pre.iter()) {
                    let ord = cmp_prerelease_id(ia, ib);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                a.pre.len().cmp(&b.pre.len())
            }
        })
}

/// Returns true if `latest` represents a strictly newer semantic version than `current`.
pub fn is_newer_semver(current: &str, latest: &str) -> bool {
    let (Some(cur), Some(lat)) = (parse_semver(current), parse_semver(latest)) else {
        return false;
    };
    cmp_semver(&lat, &cur) == Ordering::Greater
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use crate::config::AiProvider;
    use crate::pii::{
        sanitize_diagnostic_bundle, DiagnosticHop, DiagnosticProcess, PiiContext,
        RawDiagnosticContext,
    };

    fn read_http_request(stream: &mut std::net::TcpStream) -> (String, String) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;

        loop {
            let n = stream.read(&mut tmp).expect("read mock request");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    header_end = Some(end);
                    let headers_str = String::from_utf8_lossy(&buf[..pos]);
                    for line in headers_str.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if buf.len() >= end + content_len {
                    break;
                }
            }
        }

        let end = header_end.unwrap_or(buf.len());
        let headers = String::from_utf8_lossy(&buf[..end]).into_owned();
        let body = String::from_utf8_lossy(&buf[end..]).into_owned();
        (headers, body)
    }

    fn write_http_response(stream: &mut std::net::TcpStream, status: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).expect("write mock response");
        stream.flush().expect("flush mock response");
    }

    #[test]
    fn test_copyable_ai_prompt_is_indonesian_and_pii_free() {
        let pii = PiiContext {
            local_username: "Andi".to_string(),
            hostname: "DESKTOP-TEST99".to_string(),
            local_macs: vec!["AA:BB:CC:DD:EE:FF".to_string()],
            bssids: vec!["11:22:33:44:55:66".to_string()],
            ssids: vec!["Rumah_5G".to_string()],
        };
        let raw = RawDiagnosticContext {
            game_name: "Game Test".to_string(),
            game_exe_path: Some(r"C:\Users\Andi\Games\Game.exe".to_string()),
            traffic_direction: "203.0.113.45:7777 (UDP)".to_string(),
            adapter_summary: "Wi-Fi Rumah_5G pada DESKTOP-TEST99".to_string(),
            diagnosis_summary: "Lonjakan latensi tidak teratasi.".to_string(),
            hops: vec![
                DiagnosticHop {
                    ttl: 1,
                    addr: "192.168.1.1".to_string(),
                    rtt_ms: Some(1.5),
                    lost: false,
                },
                DiagnosticHop {
                    ttl: 4,
                    addr: "203.0.113.45".to_string(),
                    rtt_ms: Some(120.0),
                    lost: false,
                },
            ],
            processes: vec![DiagnosticProcess {
                name: "Game.exe".to_string(),
                exe_path: Some(r"C:\Users\Andi\Games\Game.exe".to_string()),
                tx_bytes_per_sec: 12_000,
                rx_bytes_per_sec: 48_000,
                action_taken: None,
            }],
            raw_logs: vec!["Host DESKTOP-TEST99 SSID Rumah_5G ip 203.0.113.45".to_string()],
        };
        let bundle = sanitize_diagnostic_bundle(&raw, &pii);
        let prompt = format_copyable_ai_prompt(&bundle);

        assert!(prompt.contains("Ringkasan Diagnosa DPing"));
        assert!(prompt.contains("Arah Trafik"));
        assert!(prompt.contains("Aplikasi Jaringan"));
        assert!(
            !prompt.contains("203.0.113.45")
                && !prompt.contains("DESKTOP-TEST99")
                && !prompt.contains("Rumah_5G")
                && !prompt.contains("Andi")
        );
    }

    #[test]
    fn test_submit_admin_ticket_and_release_check_against_local_tcp_mock() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            // 1) Admin ticket 200 OK
            let (mut s1, _) = listener.accept().expect("accept ticket ok");
            let (h1, b1) = read_http_request(&mut s1);
            assert!(h1.starts_with("POST /ticket "));
            let parsed: UnknownIssueTicket =
                serde_json::from_str(&b1).expect("ticket body must be valid JSON");
            assert_eq!(parsed.issue_signature, "sig_test_1");
            write_http_response(&mut s1, "200 OK", r#"{"ok":true}"#);

            // 2) Admin ticket 429 Too Many Requests
            let (mut s2, _) = listener.accept().expect("accept ticket 429");
            let _ = read_http_request(&mut s2);
            write_http_response(&mut s2, "429 Too Many Requests", r#"{"error":"slow down"}"#);

            // 3) GitHub releases JSON v0.2.0
            let (mut s3, _) = listener.accept().expect("accept release");
            let (h3, _) = read_http_request(&mut s3);
            assert!(h3.starts_with("GET /releases/latest "));
            assert!(h3.to_ascii_lowercase().contains("user-agent: dping/0.1.0"));
            write_http_response(
                &mut s3,
                "200 OK",
                r#"{"tag_name":"v0.2.0","html_url":"https://github.com/org/dping/releases/tag/v0.2.0","body":"Perbaikan analisa hop"}"#,
            );
        });

        let ticket = UnknownIssueTicket {
            app_version: "0.1.0".to_string(),
            issue_signature: "sig_test_1".to_string(),
            created_at_epoch_s: 1_700_000_123,
            bundle: SanitizedBundle::default(),
            ai_summary: None,
        };
        let ticket_url = format!("http://{addr}/ticket");
        submit_admin_ticket(&ticket_url, &ticket).expect("200 OK ticket submit");

        let err = submit_admin_ticket(&ticket_url, &ticket).unwrap_err();
        assert!(matches!(err, IntegrationError::RateLimited { status: 429, .. }));

        let release_url = format!("http://{addr}/releases/latest");
        let release = check_latest_release(&release_url, "0.1.0")
            .expect("release check should succeed")
            .expect("v0.2.0 must be newer than 0.1.0");
        assert_eq!(
            release,
            ReleaseInfo {
                version: "0.2.0".to_string(),
                html_url: "https://github.com/org/dping/releases/tag/v0.2.0".to_string(),
                notes: "Perbaikan analisa hop".to_string(),
                assets: Vec::new(),
            }
        );

        server.join().expect("mock server thread");
    }

    #[test]
    fn test_is_newer_semver_cases() {
        assert!(is_newer_semver("0.1.0", "0.2.0"));
        assert!(is_newer_semver("0.1.0", "v0.1.1"));
        assert!(is_newer_semver("1.0.0", "2.0.0"));
        assert!(!is_newer_semver("0.2.0", "0.2.0"));
        assert!(!is_newer_semver("0.2.0", "v0.1.9"));
        assert!(!is_newer_semver("0.2.0-beta.1", "0.2.0-alpha.1"));
        assert!(is_newer_semver("0.2.0-beta.1", "0.2.0"));
    }

    #[test]
    fn test_consult_ai_readonly_openai_and_gemini_headers_and_no_key_leak() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ai server");
        let addr = listener.local_addr().unwrap();
        let secret_key = "sk-super-secret-do-not-leak-9876";

        let server = thread::spawn(move || {
            // 1) OpenAI-compatible 200 OK
            let (mut s1, _) = listener.accept().expect("accept openai");
            let (h1, b1) = read_http_request(&mut s1);
            assert!(h1.to_ascii_lowercase().contains("authorization: bearer sk-super-secret-do-not-leak-9876"));
            assert!(b1.contains("read-only") || b1.contains("hanya memberi analisa"));
            write_http_response(
                &mut s1,
                "200 OK",
                r#"{"choices":[{"message":{"content":"Periksa koneksi Wi-Fi Anda."}}]}"#,
            );

            // 2) Gemini 200 OK using x-goog-api-key header (not URL query param)
            let (mut s2, _) = listener.accept().expect("accept gemini");
            let (h2, _) = read_http_request(&mut s2);
            assert!(!h2.lines().next().unwrap_or("").contains("sk-super-secret"));
            assert!(h2.to_ascii_lowercase().contains("x-goog-api-key: sk-super-secret-do-not-leak-9876"));
            write_http_response(
                &mut s2,
                "200 OK",
                r#"{"candidates":[{"content":{"parts":[{"text":"Rute ISP tampak bergeser."}]}}]}"#,
            );

            // 3) Error echoing key must not leak API key in IntegrationError
            let (mut s3, _) = listener.accept().expect("accept error");
            let _ = read_http_request(&mut s3);
            write_http_response(
                &mut s3,
                "401 Unauthorized",
                r#"{"error":{"message":"bad key sk-super-secret-do-not-leak-9876"}}"#,
            );
        });

        let openai_cfg = AiConfig {
            enabled: true,
            provider: AiProvider::OpenAiCompatible,
            endpoint_url: format!("http://{addr}/v1/chat/completions"),
            model: "test-model".to_string(),
            encrypted_api_key_b64: None,
        };
        let reply = consult_ai_readonly(&openai_cfg, secret_key, &SanitizedBundle::default(), None)
            .expect("openai consult");
        assert_eq!(reply, "Periksa koneksi Wi-Fi Anda.");

        let gemini_cfg = AiConfig {
            enabled: true,
            provider: AiProvider::Gemini,
            endpoint_url: format!("http://{addr}/v1beta/models/gemini-2.0-flash:generateContent"),
            model: "gemini-2.0-flash".to_string(),
            encrypted_api_key_b64: None,
        };
        let reply = consult_ai_readonly(&gemini_cfg, secret_key, &SanitizedBundle::default(), Some("sering malam hari"))
            .expect("gemini consult");
        assert_eq!(reply, "Rute ISP tampak bergeser.");

        let err = consult_ai_readonly(&openai_cfg, secret_key, &SanitizedBundle::default(), None)
            .unwrap_err();
        assert!(!err.to_string().contains(secret_key), "error leaked API key: {err}");

        server.join().expect("mock ai server");
    }

    #[test]
    fn test_parse_url_and_repo_validation() {
        assert_eq!(
            parse_url("https://api.github.com/repos/a/b/releases/latest").unwrap(),
            ParsedUrl {
                secure: true,
                host: "api.github.com".to_string(),
                port: 443,
                object_path: "/repos/a/b/releases/latest".to_string(),
            }
        );
        assert_eq!(
            parse_url("http://[::1]:8080/hook?a=1").unwrap(),
            ParsedUrl {
                secure: false,
                host: "::1".to_string(),
                port: 8080,
                object_path: "/hook?a=1".to_string(),
            }
        );
        assert!(parse_url("ftp://example.com/a").is_err());
        assert!(resolve_release_url("../evil").is_err());
        assert!(resolve_release_url("owner/repo/extra").is_err());
        assert_eq!(
            resolve_release_url("dimas/dping").unwrap(),
            "https://api.github.com/repos/dimas/dping/releases/latest"
        );
    }

    #[test]
    fn test_consult_ai_and_ticket_reject_non_loopback_http_and_do_not_follow_redirect() {
        let cfg_plain = AiConfig {
            enabled: true,
            provider: AiProvider::OpenAiCompatible,
            endpoint_url: "http://api.openai.com/v1/chat/completions".to_string(),
            model: "gpt-4o-mini".to_string(),
            encrypted_api_key_b64: None,
        };
        let err = consult_ai_readonly(&cfg_plain, "sk-test", &SanitizedBundle::default(), None)
            .unwrap_err();
        assert!(
            matches!(err, IntegrationError::InvalidUrl(_)),
            "non-loopback http:// must be rejected for AI consult, got {err:?}"
        );

        let ticket = UnknownIssueTicket {
            app_version: "0.1.0".to_string(),
            issue_signature: "sig".to_string(),
            created_at_epoch_s: 1,
            bundle: SanitizedBundle::default(),
            ai_summary: None,
        };
        let err2 = submit_admin_ticket("http://example.com/ticket", &ticket).unwrap_err();
        assert!(
            matches!(err2, IntegrationError::InvalidUrl(_)),
            "non-loopback http:// must be rejected for admin ticket, got {err2:?}"
        );

        let target = TcpListener::bind("127.0.0.1:0").expect("bind redirect target");
        let target_addr = target.local_addr().unwrap();
        target.set_nonblocking(true).unwrap();

        let redirector = TcpListener::bind("127.0.0.1:0").expect("bind redirector");
        let redir_addr = redirector.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut s, _) = redirector.accept().expect("accept redirector");
            let _ = read_http_request(&mut s);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            s.write_all(resp.as_bytes()).unwrap();
            s.flush().unwrap();
        });

        let cfg_redir = AiConfig {
            enabled: true,
            provider: AiProvider::Gemini,
            endpoint_url: format!("http://{redir_addr}/models:generateContent"),
            model: "gemini-2.0-flash".to_string(),
            encrypted_api_key_b64: None,
        };
        let err3 = consult_ai_readonly(&cfg_redir, "sk-redir-secret", &SanitizedBundle::default(), None)
            .unwrap_err();
        server.join().unwrap();

        assert!(
            matches!(err3, IntegrationError::HttpStatus { status: 302, .. }),
            "expected 302 non-followed redirect error, got {err3:?}"
        );
        assert!(
            target.accept().is_err(),
            "redirect target must NOT receive any forwarded request"
        );
    }

    #[test]
    fn test_consult_ai_readonly_scrubs_user_note_pii() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ai pii");
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            let (_h, body) = read_http_request(&mut s);
            assert!(!body.contains("203.0.113.45"), "leaked IPv4 in user_note: {body}");
            assert!(!body.contains("Andi"), "leaked username path in user_note: {body}");
            write_http_response(
                &mut s,
                "200 OK",
                r#"{"choices":[{"message":{"content":"Aman."}}]}"#,
            );
        });

        let cfg = AiConfig {
            enabled: true,
            provider: AiProvider::OpenAiCompatible,
            endpoint_url: format!("http://{addr}/v1/chat/completions"),
            model: "m".to_string(),
            encrypted_api_key_b64: None,
        };
        let reply = consult_ai_readonly(
            &cfg,
            "sk-ok",
            &SanitizedBundle::default(),
            Some(r"ping ke 203.0.113.45 dari C:\Users\Andi\Games\MyGame.exe"),
        )
        .expect("consult should succeed");
        assert_eq!(reply, "Aman.");
        server.join().unwrap();
    }

    #[test]
    fn test_proxy_chat_and_report_against_local_mock() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock proxy");
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            // 1. /chat
            let (mut s1, _) = listener.accept().expect("accept chat");
            let (h1, b1) = read_http_request(&mut s1);
            assert!(h1.starts_with("POST /chat "), "unexpected chat request line: {h1}");
            assert!(!b1.contains("203.0.113.99"), "leaked IPv4 in chat: {b1}");
            write_http_response(&mut s1, "200 OK", r#"{"reply":"Cek sinyal Wi-Fi Anda."}"#);

            // 2. /report
            let (mut s2, _) = listener.accept().expect("accept report");
            let (h2, b2) = read_http_request(&mut s2);
            assert!(h2.starts_with("POST /report "), "unexpected report line: {h2}");
            assert!(b2.contains("sig_test"), "missing signature in report: {b2}");
            write_http_response(&mut s2, "200 OK", r#"{"ok":true}"#);
        });

        let base = format!("http://{addr}/");
        let reply = consult_proxy_chat(
            &base,
            None,
            &[ChatTurn {
                role: "assistant".to_string(),
                content: "Halo!".to_string(),
            }],
            "Kenapa ping ke 203.0.113.99 spike?",
            &PiiContext::default(),
        )
        .expect("proxy chat should succeed");
        assert_eq!(reply, "Cek sinyal Wi-Fi Anda.");

        let ticket = UnknownIssueTicket {
            issue_signature: "sig_test".to_string(),
            app_version: "0.2.5".to_string(),
            created_at_epoch_s: 1,
            ai_summary: None,
            bundle: SanitizedBundle::default(),
        };
        submit_proxy_report(&base, &ticket).expect("proxy report should succeed");
        server.join().unwrap();
    }

    #[test]
    fn test_sha256_hex_and_parse_sha256sums() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let sums = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  dping-v0.2.5-windows-x64-portable.exe\n";
        assert_eq!(
            parse_sha256sums(sums, "dping-v0.2.5-windows-x64-portable.exe").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(parse_sha256sums(sums, "missing.exe").is_none());
    }
}
