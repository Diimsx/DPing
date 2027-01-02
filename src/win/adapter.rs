use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, HANDLE, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IF_OPER_STATUS;
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
    WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, wlan_intf_opcode_channel_number,
    wlan_intf_opcode_current_connection,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::core::PCWSTR;

use crate::pii::PiiContext;
use crate::snapshot::LiveProcessInfo;

use super::{AdapterAudit, AdapterAuditor, LinkType, exe_basename, read_wide_ptr, to_wide_null};

const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_TUNNEL: u32 = 131;
const IF_OPER_STATUS_UP: IF_OPER_STATUS = IF_OPER_STATUS(1);

/// Default DNS servers offered by the Diagnostics DNS benchmark.
pub const DEFAULT_DNS_CANDIDATES: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "8.8.8.8",
    "8.8.4.4",
    "208.67.222.222",
];

/// Candidate adapter metadata inspected for generic VPN / tunnel detection.
#[derive(Debug, Clone, Copy)]
pub struct AdapterVpnCandidate<'a> {
    pub if_type: u32,
    pub is_up: bool,
    pub has_default_gateway: bool,
    pub is_primary: bool,
    pub friendly_name: &'a str,
    pub description: &'a str,
}

const BUILTIN_TRANSITION_KEYWORDS: &[&str] = &[
    "teredo",
    "6to4",
    "ip-https",
    "iphttps",
    "isatap",
    "loopback",
    "kernel debug",
    "bluetooth device",
    "wan miniport",
];

const HYPERVISOR_ADAPTER_KEYWORDS: &[&str] = &[
    "hyper-v",
    "vethernet",
    "wsl",
    "vmware",
    "virtualbox",
    "vboxnet",
    "docker",
];

const VPN_ADAPTER_PHRASES: &[&str] = &[
    "vpn",
    "tunnel",
    "wintun",
    "wireguard",
    "openvpn",
    "tap-windows",
    "nordlynx",
    "nordvpn",
    "proton",
    "mullvad",
    "expressvpn",
    "surfshark",
    "cyberghost",
    "tailscale",
    "softether",
    "anyconnect",
    "forticlient",
    "fortinet",
    "globalprotect",
    "palo alto",
    "juniper",
    "sstp",
    "l2tp",
    "pptp",
    "ikev2",
    "zerotier",
    "hamachi",
    "radmin",
    "cloudflare warp",
    "warp",
    "exitlag",
    "mudfish",
    "wtfast",
    "gearup",
    "lagofast",
    "clash",
    "sing-box",
    "v2ray",
    "xray",
    "nekoray",
    "outline",
    "shadowsocks",
    "kerio",
    "netbird",
    "ngrok",
    "pritunl",
    "viscosity",
    "mysterium",
    "windscribe",
    "private internet access",
    "ipvanish",
    "hotspot shield",
    "psiphon",
    "lantern",
    "playit",
];

const VPN_TOKEN_WORDS: &[&str] = &["tun", "tap", "wg", "pia", "tinc", "nebula"];

const VPN_PROCESS_KEYWORDS: &[&str] = &[
    "vpn",
    "wireguard",
    "wintun",
    "tailscale",
    "zerotier",
    "hamachi",
    "radmin",
    "warp-svc",
    "cloudflared",
    "exitlag",
    "mudfish",
    "wtfast",
    "gearup",
    "lagofast",
    "clash",
    "sing-box",
    "v2ray",
    "xray",
    "nekoray",
    "shadowsocks",
    "softether",
    "anyconnect",
    "forticlient",
    "pangpa",
    "netbird",
    "pritunl",
    "windscribe",
    "surfshark",
    "mullvad",
    "protonvpn",
    "nordvpn",
    "expressvpn",
    "psiphon",
];

fn contains_token_word(text_lower: &str, word: &str) -> bool {
    text_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == word || (tok.starts_with(word) && tok[word.len()..].chars().all(|c| c.is_ascii_digit())))
}

/// Removes bracketed network IDs or braced GUIDs (e.g. ZeroTier `[b103a835d2af5242]`) from labels.
pub fn sanitize_adapter_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut skip_close: Option<char> = None;
    for ch in raw.chars() {
        if let Some(close) = skip_close {
            if ch == close {
                skip_close = None;
                out.push(' ');
            }
            continue;
        }
        if ch == '[' {
            skip_close = Some(']');
            continue;
        }
        if ch == '{' {
            skip_close = Some('}');
            continue;
        }
        out.push(ch);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn matches_any_keyword(text_lower: &str, list: &[&str]) -> bool {
    list.iter().any(|kw| text_lower.contains(kw))
}

/// Classifies whether an active network adapter looks like ANY VPN, tunnel, or virtual relay
/// (far beyond Hamachi/Radmin/ZeroTier/WARP) using `IfType`, keywords, and secondary default routes.
pub fn classify_vpn_or_tunnel_adapter(cand: &AdapterVpnCandidate<'_>) -> Option<String> {
    if !cand.is_up {
        return None;
    }

    let combined = format!("{} {}", cand.friendly_name, cand.description).to_ascii_lowercase();
    if matches_any_keyword(&combined, BUILTIN_TRANSITION_KEYWORDS) {
        return None;
    }

    let is_hypervisor = matches_any_keyword(&combined, HYPERVISOR_ADAPTER_KEYWORDS);
    if is_hypervisor && !cand.has_default_gateway && !cand.is_primary {
        return None;
    }

    let is_tunnel_type = matches!(
        cand.if_type,
        IF_TYPE_TUNNEL | IF_TYPE_PPP | IF_TYPE_PROP_VIRTUAL
    );
    let matches_phrase = matches_any_keyword(&combined, VPN_ADAPTER_PHRASES);
    let matches_token = VPN_TOKEN_WORDS
        .iter()
        .any(|tok| contains_token_word(&combined, tok));
    let is_secondary_gateway = !cand.is_primary && cand.has_default_gateway;

    if !(is_tunnel_type || matches_phrase || matches_token || is_secondary_gateway) {
        return None;
    }

    let label_src = if !cand.friendly_name.trim().is_empty() {
        cand.friendly_name
    } else {
        cand.description
    };
    let label = sanitize_adapter_label(label_src);
    let display = if label.is_empty() {
        "Tunnel/VPN".to_string()
    } else {
        label
    };

    if cand.is_primary {
        Some(format!("{display} (jalur game melewati VPN/tunnel!)"))
    } else if is_secondary_gateway && !(is_tunnel_type || matches_phrase || matches_token) {
        Some(format!("{display} (adapter virtual dengan rute default sekunder)"))
    } else {
        Some(format!("{display} (adapter VPN/tunnel aktif)"))
    }
}

/// Returns `true` when `name` matches any generic VPN, tunnel, or proxy-relay executable name.
pub fn is_vpn_process_name(name: &str) -> bool {
    let lower = exe_basename(name).to_ascii_lowercase();
    VPN_PROCESS_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

const PROTECTED_SERVICE_NAMES: &[&str] = &[
    "vgc",
    "vgk",
    "dnscache",
    "dhcp",
    "nlasvc",
    "netprofm",
    "wlansvc",
    "wwansvc",
    "bfe",
    "mpssvc",
    "windefend",
    "securityhealthservice",
    "rpcss",
    "dcomlaunch",
    "eventlog",
    "winmgmt",
    "wuauserv",
    "dosvc",
    "usosvc",
    "bits",
    // Built-in Windows remote-access / VPN transport services (must never be stopped).
    "sstpsvc",
    "rasman",
    "rasauto",
    "ikeext",
    "policyagent",
    "remoteaccess",
    "sharedaccess",
];

/// Returns `true` when a running Windows service appears to belong to ANY VPN/tunnel software
/// (excluding OS-critical, networking core, and anti-cheat services).
pub fn is_vpn_service_candidate(
    service_name: &str,
    display_name: &str,
    process_name: Option<&str>,
) -> bool {
    let svc_lower = service_name.trim().to_ascii_lowercase();
    if svc_lower.is_empty() || PROTECTED_SERVICE_NAMES.contains(&svc_lower.as_str()) {
        return false;
    }

    let combined = format!("{service_name} {display_name}").to_ascii_lowercase();
    if matches_any_keyword(&combined, BUILTIN_TRANSITION_KEYWORDS) {
        return false;
    }

    let by_service = matches_any_keyword(&combined, VPN_ADAPTER_PHRASES)
        || VPN_PROCESS_KEYWORDS.iter().any(|kw| combined.contains(kw))
        || VPN_TOKEN_WORDS
            .iter()
            .any(|tok| contains_token_word(&combined, tok));
    let by_proc = process_name.is_some_and(is_vpn_process_name);

    by_service || by_proc
}

/// Detects running VPN, tunnel, or proxy-relay background processes passively (zero `OpenProcess`).
pub fn detect_vpn_processes(procs: &[LiveProcessInfo]) -> Vec<String> {
    let mut found = Vec::new();
    for p in procs {
        let base = exe_basename(&p.name);
        if is_vpn_process_name(base) {
            let entry = format!("{base} (proses VPN/tunnel berjalan di latar belakang)");
            if !found.iter().any(|e: &String| e.eq_ignore_ascii_case(&entry)) {
                found.push(entry);
            }
        }
    }
    found
}
const NET_ADAPTER_CLASS_KEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

#[derive(Debug, Default, Clone, Copy)]
pub struct WinAdapterAuditor;

struct OwnedWlanHandle(HANDLE);

impl Drop for OwnedWlanHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: Handle opened by `WlanOpenHandle`.
            unsafe {
                let _ = WlanCloseHandle(self.0, None);
            }
        }
    }
}

struct WlanMemGuard(*const c_void);

impl Drop for WlanMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Pointer returned by `WlanEnumInterfaces` or `WlanQueryInterface`.
            unsafe {
                WlanFreeMemory(self.0);
            }
        }
    }
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: Handle opened by `RegOpenKeyExW`.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn format_guid_braced(guid: &windows::core::GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}

unsafe fn read_pstr(ptr: windows::core::PSTR) -> String {
    if ptr.0.is_null() {
        return String::new();
    }
    // SAFETY: Caller guarantees `ptr` points to a NUL-terminated C string from Win32 API.
    unsafe { std::ffi::CStr::from_ptr(ptr.0.cast()) }
        .to_string_lossy()
        .into_owned()
}

unsafe fn sockaddr_to_ip(sa: *const windows::Win32::Networking::WinSock::SOCKADDR, len: i32) -> Option<IpAddr> {
    if sa.is_null() || len < 4 {
        return None;
    }
    // SAFETY: `sa` has at least 4 readable bytes (`sa_family`).
    let family = unsafe { (*sa).sa_family };
    if family == AF_INET && len as usize >= size_of::<SOCKADDR_IN>() {
        // SAFETY: `len` verified >= `size_of::<SOCKADDR_IN>()`.
        let sa_in = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
        let addr = unsafe { sa_in.sin_addr.S_un.S_addr };
        Some(IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes())))
    } else if family == AF_INET6 && len as usize >= size_of::<SOCKADDR_IN6>() {
        // SAFETY: `len` verified >= `size_of::<SOCKADDR_IN6>()`.
        let sa_in6 = unsafe { &*(sa.cast::<SOCKADDR_IN6>()) };
        let bytes = unsafe { sa_in6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

fn channel_to_band_ghz(channel: u32) -> Option<f32> {
    match channel {
        1..=14 => Some(2.4),
        32..=177 => Some(5.0),
        178..=255 => Some(6.0),
        _ => None,
    }
}

fn query_wifi_radio(adapter_guid_str: &str) -> (Option<f32>, Option<u32>) {
    let mut negotiated_version = 0u32;
    let mut client = HANDLE::default();
    // SAFETY: Standard WlanOpenHandle call.
    let err = unsafe { WlanOpenHandle(2, None, &mut negotiated_version, &mut client) };
    if err != 0 {
        return (None, None);
    }
    let client_guard = OwnedWlanHandle(client);

    let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    // SAFETY: `client_guard.0` is an open WLAN handle.
    let enum_err = unsafe { WlanEnumInterfaces(client_guard.0, None, &mut list_ptr) };
    if enum_err != 0 || list_ptr.is_null() {
        return (None, None);
    }
    let _list_guard = WlanMemGuard(list_ptr.cast());

    // SAFETY: `list_ptr` is valid; `dwNumberOfItems` bounds the flexible array.
    let count = unsafe { (*list_ptr).dwNumberOfItems as usize };
    let infos_ptr = unsafe { (*list_ptr).InterfaceInfo.as_ptr() };

    for idx in 0..count {
        // SAFETY: `idx < count` within the `WlanEnumInterfaces` allocation.
        let info = unsafe { infos_ptr.add(idx).read_unaligned() };
        let iface_guid_str = format_guid_braced(&info.InterfaceGuid);
        if !iface_guid_str.eq_ignore_ascii_case(adapter_guid_str) {
            continue;
        }

        let mut signal_percent = None;
        let mut conn_size = 0u32;
        let mut conn_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: Querying current WLAN connection attributes for matched interface GUID.
        let q_err = unsafe {
            WlanQueryInterface(
                client_guard.0,
                &info.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                None,
                &mut conn_size,
                &mut conn_ptr,
                None,
            )
        };
        if q_err == 0 && !conn_ptr.is_null() && conn_size as usize >= size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
            let _conn_guard = WlanMemGuard(conn_ptr);
            // SAFETY: `conn_size` verified >= `size_of::<WLAN_CONNECTION_ATTRIBUTES>()`.
            let attrs = unsafe { &*(conn_ptr.cast::<WLAN_CONNECTION_ATTRIBUTES>()) };
            signal_percent = Some(attrs.wlanAssociationAttributes.wlanSignalQuality);
        }

        let mut band_ghz = None;
        let mut ch_size = 0u32;
        let mut ch_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: Querying current WLAN channel number for matched interface GUID.
        let ch_err = unsafe {
            WlanQueryInterface(
                client_guard.0,
                &info.InterfaceGuid,
                wlan_intf_opcode_channel_number,
                None,
                &mut ch_size,
                &mut ch_ptr,
                None,
            )
        };
        if ch_err == 0 && !ch_ptr.is_null() && ch_size as usize >= size_of::<u32>() {
            let _ch_guard = WlanMemGuard(ch_ptr);
            // SAFETY: `ch_size` verified >= 4 bytes.
            let channel = unsafe { *(ch_ptr.cast::<u32>()) };
            band_ghz = channel_to_band_ghz(channel);
        }

        return (band_ghz, signal_percent);
    }

    (None, None)
}

fn reg_query_string(hkey: HKEY, name: &str) -> Option<String> {
    let w_name = to_wide_null(name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len = 0u32;
    // SAFETY: Query required size for registry string value.
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(w_name.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if res != WIN32_ERROR(0) || reg_type != REG_SZ || byte_len < 2 || byte_len > 4096 {
        return None;
    }

    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let mut actual_len = (buf.len() * 2) as u32;
    // SAFETY: `buf` is writable for `actual_len` bytes.
    let res2 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(w_name.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&mut actual_len),
        )
    };
    if res2 != WIN32_ERROR(0) {
        return None;
    }
    let units = ((actual_len as usize) / 2).min(buf.len());
    let end = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
    Some(String::from_utf16_lossy(&buf[..end]))
}

fn reg_query_dword(hkey: HKEY, name: &str) -> Option<u32> {
    let w_name = to_wide_null(name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut val = 0u32;
    let mut byte_len = size_of::<u32>() as u32;
    // SAFETY: `val` is a 4-byte `u32` buffer.
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(w_name.as_ptr()),
            None,
            Some(&mut reg_type),
            Some((&raw mut val).cast::<u8>()),
            Some(&mut byte_len),
        )
    };
    if res == WIN32_ERROR(0) && reg_type == REG_DWORD && byte_len == size_of::<u32>() as u32 {
        Some(val)
    } else {
        None
    }
}

pub(crate) fn find_adapter_class_subkey(adapter_guid: &str) -> Option<String> {
    let class_w = to_wide_null(NET_ADAPTER_CLASS_KEY);
    let mut class_key = HKEY::default();
    // SAFETY: Opening HKLM network class key read-only.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(class_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut class_key,
        )
    } != WIN32_ERROR(0)
    {
        return None;
    }
    let class_guard = OwnedRegKey(class_key);

    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 64];
        let mut name_len = name_buf.len() as u32;
        // SAFETY: Enumerating subkeys of the network adapter class key.
        let err = unsafe {
            RegEnumKeyExW(
                class_guard.0,
                idx,
                Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if err != WIN32_ERROR(0) {
            break;
        }
        idx += 1;

        let sub_name = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
        let full_sub = format!("{NET_ADAPTER_CLASS_KEY}\\{sub_name}");
        let sub_w = to_wide_null(&full_sub);
        let mut sub_key = HKEY::default();
        // SAFETY: Opening subkey read-only to check `NetCfgInstanceId`.
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(sub_w.as_ptr()),
                Some(0),
                KEY_READ,
                &mut sub_key,
            )
        } != WIN32_ERROR(0)
        {
            continue;
        }
        let sub_guard = OwnedRegKey(sub_key);
        if let Some(cfg_id) = reg_query_string(sub_guard.0, "NetCfgInstanceId") {
            if cfg_id.eq_ignore_ascii_case(adapter_guid) {
                return Some(full_sub);
            }
        }
    }
    None
}

fn query_power_saving_enabled(adapter_guid: &str) -> Option<bool> {
    let sub_path = find_adapter_class_subkey(adapter_guid)?;
    let sub_w = to_wide_null(&sub_path);
    let mut sub_key = HKEY::default();
    // SAFETY: Opening matched adapter class registry subkey read-only.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut sub_key,
        )
    } != WIN32_ERROR(0)
    {
        return None;
    }
    let sub_guard = OwnedRegKey(sub_key);

    if let Some(eee) = reg_query_string(sub_guard.0, "*EEE") {
        if eee.trim() == "1" {
            return Some(true);
        }
    }
    if let Some(psm) = reg_query_string(sub_guard.0, "PowerSavingMode") {
        if psm.trim() == "1" {
            return Some(true);
        }
    }
    if let Some(pnp) = reg_query_dword(sub_guard.0, "PnPCapabilities") {
        // Bit 4 (0x10) + Bit 3 (0x08) = 0x18 indicates "Allow the computer to turn off this device"
        // is disabled in Windows power management.
        return Some((pnp & 0x18) != 0x18);
    }

    None
}

fn build_dns_query_packet() -> [u8; 33] {
    // Minimal DNS query for `one.one.one.one` (Type A, Class IN), RD=1.
    [
        0x12, 0x34, // Transaction ID
        0x01, 0x00, // Standard query, recursion desired
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
        0x03, b'o', b'n', b'e', // "one"
        0x03, b'o', b'n', b'e', // "one"
        0x03, b'o', b'n', b'e', // "one"
        0x03, b'o', b'n', b'e', // "one"
        0x00,       // root label
        0x00, 0x01, // QTYPE = A
        0x00, 0x01, // QCLASS = IN
    ]
}

fn probe_single_dns_udp(server: IpAddr) -> Option<f32> {
    let bind_addr: SocketAddr = match server {
        IpAddr::V4(_) => "0.0.0.0:0".parse().ok()?,
        IpAddr::V6(_) => "[::]:0".parse().ok()?,
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(800))).ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(800))).ok()?;

    let query = build_dns_query_packet();
    let started = Instant::now();
    sock.send_to(&query, SocketAddr::new(server, 53)).ok()?;

    let mut resp = [0u8; 512];
    let (len, _) = sock.recv_from(&mut resp).ok()?;
    if len >= 12 && resp[0] == 0x12 && resp[1] == 0x34 {
        Some(started.elapsed().as_secs_f32() * 1000.0)
    } else {
        None
    }
}

impl AdapterAuditor for WinAdapterAuditor {
    fn audit_active_adapter(&self, if_index: u32) -> io::Result<AdapterAudit> {
        let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
        let mut size: u32 = 16 * 1024;
        let mut buf: Vec<u64> = Vec::new();

        loop {
            buf.resize(size.div_ceil(size_of::<u64>() as u32) as usize, 0);
            let mut actual_size = (buf.len() * size_of::<u64>()) as u32;
            // SAFETY: `buf` is 8-byte aligned and writable for `actual_size` bytes.
            let err = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC.0 as u32,
                    flags,
                    None,
                    Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                    &mut actual_size,
                )
            };
            if err == ERROR_BUFFER_OVERFLOW.0 {
                size = actual_size.max(size.saturating_mul(2));
                if size > 8 * 1024 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "GetAdaptersAddresses buffer exceeded limit",
                    ));
                }
                continue;
            }
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            break;
        }

        let mut cur: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();
        let mut fallback_up: Option<*const IP_ADAPTER_ADDRESSES_LH> = None;
        let mut matched: Option<*const IP_ADAPTER_ADDRESSES_LH> = None;
        let mut all_adapters: Vec<*const IP_ADAPTER_ADDRESSES_LH> = Vec::new();

        while !cur.is_null() {
            // SAFETY: `cur` walks the linked list allocated inside `buf` by `GetAdaptersAddresses`.
            let adapter = unsafe { &*cur };
            all_adapters.push(cur);
            let v4_idx = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            if v4_idx == if_index || adapter.Ipv6IfIndex == if_index {
                matched = Some(cur);
            }
            if fallback_up.is_none()
                && adapter.OperStatus == IF_OPER_STATUS_UP
                && (adapter.IfType == IF_TYPE_ETHERNET_CSMACD || adapter.IfType == IF_TYPE_IEEE80211)
            {
                fallback_up = Some(cur);
            }
            cur = adapter.Next;
        }

        let target_ptr = matched.or(fallback_up).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("network adapter with if_index {if_index} not found"),
            )
        })?;

        let mut active_vpns = Vec::new();
        for ptr in all_adapters {
            // SAFETY: Every pointer in `all_adapters` points inside `buf`.
            let cand_ad = unsafe { &*ptr };
            let fname = unsafe { read_wide_ptr(cand_ad.FriendlyName.0, 260) };
            let desc = unsafe { read_wide_ptr(cand_ad.Description.0, 260) };
            let is_up = cand_ad.OperStatus == IF_OPER_STATUS_UP;
            let has_gw = !cand_ad.FirstGatewayAddress.is_null();
            if let Some(vpn_note) = classify_vpn_or_tunnel_adapter(&AdapterVpnCandidate {
                if_type: cand_ad.IfType,
                is_up,
                has_default_gateway: has_gw,
                is_primary: ptr == target_ptr,
                friendly_name: &fname,
                description: &desc,
            }) {
                push_unique_nonempty(&mut active_vpns, vpn_note);
            }
        }

        // SAFETY: `target_ptr` points to a valid `IP_ADAPTER_ADDRESSES_LH` inside `buf`.
        let adapter = unsafe { &*target_ptr };
        let interface_name = unsafe { read_wide_ptr(adapter.FriendlyName.0, 260) };
        let adapter_guid = unsafe { read_pstr(adapter.AdapterName) };

        let link_type = match adapter.IfType {
            IF_TYPE_IEEE80211 => LinkType::WiFi,
            IF_TYPE_ETHERNET_CSMACD => LinkType::Ethernet,
            _ => LinkType::Unknown,
        };

        let link_speed_mbps = if adapter.TransmitLinkSpeed == u64::MAX {
            0
        } else {
            adapter.TransmitLinkSpeed / 1_000_000
        };

        let mut dns_servers = Vec::new();
        let mut dns_ips = Vec::new();
        let mut dns_cur = adapter.FirstDnsServerAddress;
        while !dns_cur.is_null() {
            // SAFETY: `FirstDnsServerAddress` linked list lives inside `buf`.
            let dns_node = unsafe { &*dns_cur };
            if let Some(ip) = unsafe {
                sockaddr_to_ip(
                    dns_node.Address.lpSockaddr,
                    dns_node.Address.iSockaddrLength,
                )
            } {
                dns_servers.push(ip.to_string());
                dns_ips.push(ip);
            }
            dns_cur = dns_node.Next;
        }

        let (wifi_band_ghz, signal_percent, wifi_interface_guid) = if link_type == LinkType::WiFi {
            let (band, sig) = query_wifi_radio(&adapter_guid);
            (band, sig, Some(adapter_guid.clone()))
        } else {
            (None, None, None)
        };

        let power_saving_enabled = query_power_saving_enabled(&adapter_guid);

        let probe_target = dns_ips
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4())
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let dns_probe_ms = probe_single_dns_udp(probe_target);

        Ok(AdapterAudit {
            interface_name,
            link_type,
            wifi_band_ghz,
            signal_percent,
            link_speed_mbps,
            power_saving_enabled,
            dns_servers,
            dns_probe_ms,
            wifi_interface_guid,
            active_vpns,
        })
    }

    fn benchmark_dns(&self, candidates: &[IpAddr]) -> Vec<(IpAddr, Option<f32>)> {
        candidates
            .iter()
            .copied()
            .map(|ip| (ip, probe_single_dns_udp(ip)))
            .collect()
    }
}

fn format_mac_variants(bytes: &[u8]) -> [String; 2] {
    let colon = bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let hyphen = bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("-");
    [colon, hyphen]
}

fn push_unique_nonempty(dst: &mut Vec<String>, value: String) {
    if !value.is_empty() && !dst.iter().any(|existing| existing.eq_ignore_ascii_case(&value)) {
        dst.push(value);
    }
}

/// Collects local PII tokens (username, hostname, adapter MACs, active Wi-Fi BSSIDs/SSIDs)
/// read-only so clipboard, AI, and admin egress scrub them completely.
pub fn collect_local_pii_context() -> PiiContext {
    let mut pii = PiiContext {
        local_username: std::env::var("USERNAME").unwrap_or_default(),
        hostname: std::env::var("COMPUTERNAME").unwrap_or_default(),
        local_macs: Vec::new(),
        bssids: Vec::new(),
        ssids: Vec::new(),
    };

    // Read local MAC addresses from GetAdaptersAddresses.
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    loop {
        buf.resize(size.div_ceil(size_of::<u64>() as u32) as usize, 0);
        let mut actual_size = (buf.len() * size_of::<u64>()) as u32;
        // SAFETY: `buf` is 8-byte aligned and writable for `actual_size` bytes.
        let err = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut actual_size,
            )
        };
        if err == ERROR_BUFFER_OVERFLOW.0 {
            size = actual_size.max(size.saturating_mul(2));
            if size > 8 * 1024 * 1024 {
                break;
            }
            continue;
        }
        if err == 0 {
            ok = true;
        }
        break;
    }

    if ok {
        let mut cur: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();
        while !cur.is_null() {
            // SAFETY: Linked list resides inside `buf`.
            let adapter = unsafe { &*cur };
            let mac_len = (adapter.PhysicalAddressLength as usize).min(adapter.PhysicalAddress.len());
            if mac_len == 6 {
                let mac_bytes = &adapter.PhysicalAddress[..mac_len];
                if mac_bytes.iter().any(|&b| b != 0) {
                    for variant in format_mac_variants(mac_bytes) {
                        push_unique_nonempty(&mut pii.local_macs, variant);
                    }
                }
            }
            cur = adapter.Next;
        }
    }

    // Read active Wi-Fi SSIDs and BSSIDs read-only via WLAN API (graceful when WLAN service absent).
    let mut negotiated_version = 0u32;
    let mut client = HANDLE::default();
    if unsafe { WlanOpenHandle(2, None, &mut negotiated_version, &mut client) } == 0 {
        let client_guard = OwnedWlanHandle(client);
        let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if unsafe { WlanEnumInterfaces(client_guard.0, None, &mut list_ptr) } == 0
            && !list_ptr.is_null()
        {
            let _list_guard = WlanMemGuard(list_ptr.cast());
            let count = unsafe { (*list_ptr).dwNumberOfItems as usize };
            let infos_ptr = unsafe { std::ptr::addr_of!((*list_ptr).InterfaceInfo).cast::<windows::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO>() };
            for idx in 0..count {
                let info = unsafe { infos_ptr.add(idx).read_unaligned() };
                let mut conn_size = 0u32;
                let mut conn_ptr: *mut c_void = std::ptr::null_mut();
                let q_err = unsafe {
                    WlanQueryInterface(
                        client_guard.0,
                        &info.InterfaceGuid,
                        wlan_intf_opcode_current_connection,
                        None,
                        &mut conn_size,
                        &mut conn_ptr,
                        None,
                    )
                };
                if q_err == 0
                    && !conn_ptr.is_null()
                    && conn_size as usize >= size_of::<WLAN_CONNECTION_ATTRIBUTES>()
                {
                    let _conn_guard = WlanMemGuard(conn_ptr);
                    let attrs = unsafe { &*(conn_ptr.cast::<WLAN_CONNECTION_ATTRIBUTES>()) };
                    let bssid = &attrs.wlanAssociationAttributes.dot11Bssid;
                    if bssid.iter().any(|&b| b != 0) {
                        for variant in format_mac_variants(bssid) {
                            push_unique_nonempty(&mut pii.bssids, variant);
                        }
                    }
                    let ssid_len = (attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize)
                        .min(attrs.wlanAssociationAttributes.dot11Ssid.ucSSID.len());
                    if ssid_len > 0 {
                        let ssid = String::from_utf8_lossy(
                            &attrs.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len],
                        )
                        .into_owned();
                        push_unique_nonempty(&mut pii.ssids, ssid);
                    }
                }
            }
        }
    }

    pii
}

/// Detects the active adapter's private IPv4 default gateway so the UI can open the router page.
pub fn detect_default_gateway_ipv4() -> Option<Ipv4Addr> {
    use crate::win::{NetworkProber, WinNetworkProber};

    let if_index = WinNetworkProber
        .best_interface_for(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        .ok()?;
    let mut size = 16_384u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        let words = (size as usize).div_ceil(size_of::<u64>()).max(1);
        buf.resize(words, 0);
        size = (buf.len() * size_of::<u64>()) as u32;
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut size,
            )
        };
        if ret == 0 {
            let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            while !cur.is_null() {
                let ad = unsafe { &*cur };
                if unsafe { ad.Anonymous1.Anonymous.IfIndex } == if_index {
                    let mut gw = ad.FirstGatewayAddress;
                    while !gw.is_null() {
                        let node = unsafe { &*gw };
                        if let Some(IpAddr::V4(v4)) =
                            unsafe { sockaddr_to_ip(node.Address.lpSockaddr, node.Address.iSockaddrLength) }
                        {
                            if v4.is_private() {
                                return Some(v4);
                            }
                        }
                        gw = node.Next;
                    }
                }
                cur = ad.Next;
            }
            return None;
        }
        if ret != ERROR_BUFFER_OVERFLOW.0 {
            return None;
        }
    }
    None
}

/// Severity grade for local idle-vs-loaded bufferbloat latency increase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferbloatGrade {
    Normal,
    Moderate,
    Severe,
}

/// Classifies the latency delta between idle and loaded ping medians.
///
/// Thresholds match standard queue-delay guidance: `<30 ms` Normal, `30..=100 ms` Moderate,
/// `>100 ms` Severe. Negative deltas are clamped to `0.0 ms` and rounded to 0.1 ms for display.
pub fn classify_bufferbloat(idle_p50_ms: f32, loaded_p50_ms: f32) -> (BufferbloatGrade, f32) {
    let raw_delta = (loaded_p50_ms - idle_p50_ms).max(0.0);
    let rounded = (raw_delta * 10.0).round() / 10.0;
    let grade = if rounded < 30.0 {
        BufferbloatGrade::Normal
    } else if rounded <= 100.0 {
        BufferbloatGrade::Moderate
    } else {
        BufferbloatGrade::Severe
    };
    (grade, rounded)
}

/// Runs a lightweight read-only ICMP burst against `target` and returns its median RTT in ms.
pub fn measure_burst_p50(target: IpAddr, count: usize) -> Option<f32> {
    use crate::win::{NetworkProber, WinNetworkProber};

    if count == 0 {
        return None;
    }
    let prober = WinNetworkProber;
    let mut samples = Vec::with_capacity(count);
    for i in 0..count {
        if let Ok(Some(rtt)) = prober.ping_once(target, 900) {
            if rtt.is_finite() && rtt >= 0.0 {
                samples.push(rtt);
            }
        }
        if i + 1 < count {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    if samples.is_empty() {
        return None;
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    Some(samples[(samples.len() - 1) / 2])
}

/// Official Cloudflare WARP download URL opened when `warp-cli` is not yet installed.
pub const WARP_DOWNLOAD_URL: &str = "https://one.one.one.one/";

/// Read-only status of Cloudflare WARP on the local PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarpState {
    NotInstalled,
    Connected,
    Connecting,
    Disconnected,
    Disconnecting,
    Unknown(String),
}

/// Summary statistics from an A/B latency benchmark (either connection A/B or WARP A/B).
#[derive(Debug, Clone, PartialEq)]
pub struct AbBenchResult {
    pub avg_ms: f32,
    pub p95_ms: f32,
    pub max_ms: f32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub samples: usize,
}

/// Comparison result between ping without WARP vs ping with WARP enabled.
#[derive(Debug, Clone, PartialEq)]
pub struct WarpAbResult {
    pub without_warp: AbBenchResult,
    pub with_warp: AbBenchResult,
    pub restored_to_connected: bool,
}

/// Live Wi-Fi radio snapshot parsed from `netsh wlan show interfaces` (read-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiRssiSnapshot {
    pub band_label: String,
    pub channel: Option<u32>,
    pub signal_percent: Option<u32>,
    pub rssi_dbm: Option<i32>,
    pub rx_mbps: Option<String>,
    pub tx_mbps: Option<String>,
}

/// Active non-game network consumer detected via TCP connection table (works without admin/driver).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveNetApp {
    pub pid: u32,
    pub exe_name: String,
    pub tcp_connections: usize,
}

fn find_warp_cli_path() -> Option<std::path::PathBuf> {
    let candidates = [
        r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe",
        r"C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe",
    ];
    candidates
        .iter()
        .map(std::path::PathBuf::from)
        .find(|p| p.exists())
}

/// Parses `warp-cli --no-paginate --no-ansi status` output without side effects.
pub fn parse_warp_status_output(output: &str) -> WarpState {
    let lower = output.to_ascii_lowercase();
    if lower.contains("disconnecting") {
        WarpState::Disconnecting
    } else if lower.contains("disconnected") {
        WarpState::Disconnected
    } else if lower.contains("connecting") {
        WarpState::Connecting
    } else if lower.contains("connected") {
        WarpState::Connected
    } else {
        let trimmed = output.trim();
        WarpState::Unknown(if trimmed.is_empty() {
            "tanpa keluaran".to_string()
        } else {
            trimmed.chars().take(80).collect()
        })
    }
}

/// Detects whether Cloudflare WARP is installed and queries its status read-only (never modifies it).
pub fn detect_warp_status() -> WarpState {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(cli_path) = find_warp_cli_path() else {
        return WarpState::NotInstalled;
    };

    match Command::new(cli_path)
        .args(["--no-paginate", "--no-ansi", "status"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.trim().is_empty() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                parse_warp_status_output(&stderr)
            } else {
                parse_warp_status_output(&stdout)
            }
        }
        Err(err) => WarpState::Unknown(err.to_string()),
    }
}

/// Connects or disconnects Cloudflare WARP via the official `warp-cli` binary.
pub fn set_warp_connected(connect: bool) -> Result<WarpState, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, Instant};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(cli_path) = find_warp_cli_path() else {
        return Err("Cloudflare WARP belum terpasang di komputer ini.".to_string());
    };
    let subcmd = if connect { "connect" } else { "disconnect" };
    let out = Command::new(cli_path)
        .args(["--no-paginate", "--no-ansi", subcmd])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("gagal menjalankan warp-cli {subcmd}: {e}"))?;
    if !out.status.success() {
        let err_txt = String::from_utf8_lossy(&out.stderr);
        let msg = err_txt.trim();
        return Err(if msg.is_empty() {
            format!("warp-cli {subcmd} gagal dijalankan.")
        } else {
            format!("warp-cli {subcmd} gagal: {msg}")
        });
    }

    let deadline = Instant::now() + Duration::from_secs(8);
    let wanted = if connect {
        WarpState::Connected
    } else {
        WarpState::Disconnected
    };
    let mut last = detect_warp_status();
    while last != wanted && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(500));
        last = detect_warp_status();
    }
    Ok(last)
}

/// Computes avg/p95/max/jitter/loss summary from raw ping samples (`None` = timeout/loss).
pub fn compute_ab_stats(samples: &[Option<f32>]) -> AbBenchResult {
    if samples.is_empty() {
        return AbBenchResult {
            avg_ms: 0.0,
            p95_ms: 0.0,
            max_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 100.0,
            samples: 0,
        };
    }
    let mut valid: Vec<f32> = samples
        .iter()
        .filter_map(|s| s.filter(|v| v.is_finite() && *v >= 0.0))
        .collect();
    let lost = samples.len().saturating_sub(valid.len());
    let loss_pct = (lost as f32 * 100.0) / samples.len() as f32;
    if valid.is_empty() {
        return AbBenchResult {
            avg_ms: 0.0,
            p95_ms: 0.0,
            max_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct,
            samples: samples.len(),
        };
    }
    let avg_ms = valid.iter().sum::<f32>() / valid.len() as f32;
    let mut diffs = Vec::new();
    for pair in valid.windows(2) {
        diffs.push((pair[1] - pair[0]).abs());
    }
    let jitter_ms = if diffs.is_empty() {
        0.0
    } else {
        diffs.iter().sum::<f32>() / diffs.len() as f32
    };
    valid.sort_by(|a, b| a.total_cmp(b));
    let max_ms = *valid.last().unwrap_or(&0.0);
    let p95_idx = ((0.95 * valid.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(valid.len() - 1);
    let p95_ms = valid[p95_idx];

    AbBenchResult {
        avg_ms,
        p95_ms,
        max_ms,
        jitter_ms,
        loss_pct,
        samples: samples.len(),
    }
}

/// Measures latency statistics across `sample_count` pings spaced ~`interval_ms` apart.
pub fn measure_ab_connection(
    target: IpAddr,
    sample_count: usize,
    interval_ms: u64,
) -> AbBenchResult {
    use crate::win::{NetworkProber, WinNetworkProber};
    use std::thread;
    use std::time::Duration;

    let prober = WinNetworkProber;
    let mut results = Vec::with_capacity(sample_count);
    for i in 0..sample_count {
        let rtt = prober.ping_once(target, 1_000).ok().flatten();
        results.push(rtt);
        if i + 1 < sample_count && interval_ms > 0 {
            thread::sleep(Duration::from_millis(interval_ms));
        }
    }
    compute_ab_stats(&results)
}

/// Runs a comparative ping benchmark without WARP vs with WARP enabled, then restores
/// the user's original WARP connection state so DPing never leaves a tunnel on silently.
pub fn run_warp_ab_test(target: IpAddr) -> Result<WarpAbResult, String> {
    let initial = detect_warp_status();
    if initial == WarpState::NotInstalled {
        return Err("Cloudflare WARP belum terpasang. Unduh dulu dari tombol di bawah.".to_string());
    }
    let was_connected = initial == WarpState::Connected;

    if was_connected {
        let _ = set_warp_connected(false)?;
    }
    let without_warp = measure_ab_connection(target, 10, 450);

    let after_conn = set_warp_connected(true)?;
    if after_conn != WarpState::Connected {
        if !was_connected {
            let _ = set_warp_connected(false);
        }
        return Err("Cloudflare WARP gagal tersambung untuk uji A/B.".to_string());
    }
    let with_warp = measure_ab_connection(target, 10, 450);

    if !was_connected {
        let _ = set_warp_connected(false);
    }

    Ok(WarpAbResult {
        without_warp,
        with_warp,
        restored_to_connected: was_connected,
    })
}

/// Parses `netsh wlan show interfaces` output into a structured `WifiRssiSnapshot`.
pub fn parse_netsh_wlan_snapshot(output: &str) -> Option<WifiRssiSnapshot> {
    let mut band_label = String::new();
    let mut channel = None;
    let mut signal_percent = None;
    let mut rssi_dbm = None;
    let mut rx_mbps = None;
    let mut tx_mbps = None;

    for line in output.lines() {
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim();
        if key == "band" && !val.is_empty() {
            band_label = val.to_string();
        } else if key == "channel" {
            channel = val.parse::<u32>().ok();
        } else if key == "signal" {
            signal_percent = val.trim_end_matches('%').trim().parse::<u32>().ok();
        } else if key == "rssi" {
            rssi_dbm = val.split_whitespace().next().and_then(|s| s.parse::<i32>().ok());
        } else if key.starts_with("receive rate") && !val.is_empty() {
            rx_mbps = Some(val.to_string());
        } else if key.starts_with("transmit rate") && !val.is_empty() {
            tx_mbps = Some(val.to_string());
        }
    }

    if signal_percent.is_none() && rssi_dbm.is_none() && band_label.is_empty() {
        return None;
    }

    Some(WifiRssiSnapshot {
        band_label,
        channel,
        signal_percent,
        rssi_dbm,
        rx_mbps,
        tx_mbps,
    })
}

/// Reads the live Wi-Fi signal quality & RSSI dBm from `netsh wlan show interfaces` (read-only).
pub fn read_live_wifi_rssi() -> Option<WifiRssiSnapshot> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_netsh_wlan_snapshot(&String::from_utf8_lossy(&out.stdout))
}

/// Detects active non-system processes with open remote TCP connections (read-only, no driver).
pub fn detect_active_network_apps(exclude_exes: &[String]) -> Vec<ActiveNetApp> {
    use crate::win::{ProcessEnumerator, WinProcessEnumerator};
    use std::collections::HashMap;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP_STATE_LISTEN, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut size: u32 = 0;
    let err = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if err != 0 && err != ERROR_INSUFFICIENT_BUFFER.0 {
        return Vec::new();
    }
    if size < size_of::<u32>() as u32 {
        return Vec::new();
    }

    let word_count = (size as usize).div_ceil(size_of::<u32>()).max(4);
    let mut buf = vec![0u32; word_count];
    let mut actual_size = (buf.len() * size_of::<u32>()) as u32;
    let err2 = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast::<c_void>()),
            &mut actual_size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if err2 != 0 {
        return Vec::new();
    }

    let buf_bytes = (actual_size as usize).min(buf.len() * size_of::<u32>());
    if buf_bytes < size_of::<u32>() {
        return Vec::new();
    }

    let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let num_entries = unsafe { (*table_ptr).dwNumEntries as usize };
    let header_size = size_of::<u32>();
    let max_rows = (buf_bytes.saturating_sub(header_size)) / size_of::<MIB_TCPROW_OWNER_PID>();
    let count = num_entries.min(max_rows);
    let rows_ptr = unsafe {
        buf.as_ptr()
            .cast::<u8>()
            .add(header_size)
            .cast::<MIB_TCPROW_OWNER_PID>()
    };

    let mut counts_by_pid: HashMap<u32, usize> = HashMap::new();
    for idx in 0..count {
        let row = unsafe { rows_ptr.add(idx).read_unaligned() };
        if row.dwOwningPid == 0
            || row.dwState == MIB_TCP_STATE_LISTEN.0 as u32
            || row.dwRemoteAddr == 0
            || row.dwRemotePort == 0
        {
            continue;
        }
        *counts_by_pid.entry(row.dwOwningPid).or_insert(0) += 1;
    }

    let Ok(procs) = WinProcessEnumerator.list_processes() else {
        return Vec::new();
    };
    let mut by_exe: HashMap<String, ActiveNetApp> = HashMap::new();
    for p in procs {
        let Some(&conn_cnt) = counts_by_pid.get(&p.pid) else {
            continue;
        };
        let exe = exe_basename(&p.name).to_string();
        if exe.is_empty()
            || crate::win::process::is_protected_process(p.pid, &exe)
            || exe.eq_ignore_ascii_case("dping.exe")
            || exclude_exes.iter().any(|x| x.eq_ignore_ascii_case(&exe))
        {
            continue;
        }
        let key = exe.to_ascii_lowercase();
        let entry = by_exe.entry(key).or_insert(ActiveNetApp {
            pid: p.pid,
            exe_name: exe,
            tcp_connections: 0,
        });
        entry.tcp_connections += conn_cnt;
    }

    let mut apps: Vec<ActiveNetApp> = by_exe.into_values().collect();
    apps.sort_by(|a, b| b.tcp_connections.cmp(&a.tcp_connections));
    apps.truncate(8);
    apps
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win::{NetworkProber, WinNetworkProber};

    #[test]
    fn test_passive_adapter_audit_reads_active_interface() {
        let prober = WinNetworkProber;
        let if_index = prober
            .best_interface_for("1.1.1.1".parse().unwrap())
            .expect("best_interface_for should return active interface");
        let auditor = WinAdapterAuditor;
        let audit = auditor
            .audit_active_adapter(if_index)
            .expect("audit_active_adapter should succeed read-only");
        assert!(!audit.interface_name.is_empty());
        assert!(auditor.benchmark_dns(&[]).is_empty());
    }

    #[test]
    fn test_collect_local_pii_context_reads_machine_tokens_safely() {
        let pii = collect_local_pii_context();
        if let Ok(user) = std::env::var("USERNAME") {
            assert_eq!(pii.local_username, user);
        }
        if let Ok(host) = std::env::var("COMPUTERNAME") {
            assert_eq!(pii.hostname, host);
        }
    }

    #[test]
    fn test_generic_vpn_tunnel_detection_beyond_four_known_apps() {
        // Known 4 (ZeroTier with network ID sanitized!)
        let zt = classify_vpn_or_tunnel_adapter(&AdapterVpnCandidate {
            if_type: 6,
            is_up: true,
            has_default_gateway: true,
            is_primary: false,
            friendly_name: "ZeroTier One [b103a835d2af5242]",
            description: "ZeroTier Virtual Port",
        })
        .expect("ZeroTier must be detected");
        assert!(!zt.contains("b103a835d2af5242"), "network ID must be redacted: {zt}");

        // Unknown/other VPNs & tunnel drivers by IF_TYPE, keyword, and custom stealth gateway!
        assert!(classify_vpn_or_tunnel_adapter(&AdapterVpnCandidate {
            if_type: 53,
            is_up: true,
            has_default_gateway: false,
            is_primary: false,
            friendly_name: "wg0",
            description: "WireGuard Tunnel",
        })
        .is_some());

        assert!(classify_vpn_or_tunnel_adapter(&AdapterVpnCandidate {
            if_type: 131, // IF_TYPE_TUNNEL
            is_up: true,
            has_default_gateway: false,
            is_primary: true,
            friendly_name: "CustomGamingRoute",
            description: "Proprietary Packet Relay",
        })
        .is_some_and(|s| s.contains("jalur game")));

        assert!(classify_vpn_or_tunnel_adapter(&AdapterVpnCandidate {
            if_type: 6, // disguised as Ethernet, caught by secondary default gateway!
            is_up: true,
            has_default_gateway: true,
            is_primary: false,
            friendly_name: "MyStealthNet",
            description: "Unknown Virtual Miniport",
        })
        .is_some());

        assert!(classify_vpn_or_tunnel_adapter(&AdapterVpnCandidate {
            if_type: 6,
            is_up: true,
            has_default_gateway: false,
            is_primary: false,
            friendly_name: "ProtonTUN",
            description: "ProtonVPN Windows Adapter",
        })
        .is_some());

        // Built-in Windows transition tunnels & WSL/Hyper-V without default route must NOT spam.
        assert!(classify_vpn_or_tunnel_adapter(&AdapterVpnCandidate {
            if_type: 131,
            is_up: true,
            has_default_gateway: false,
            is_primary: false,
            friendly_name: "Teredo Tunneling Pseudo-Interface",
            description: "Microsoft Teredo Tunneling Adapter",
        })
        .is_none());

        assert!(classify_vpn_or_tunnel_adapter(&AdapterVpnCandidate {
            if_type: 6,
            is_up: true,
            has_default_gateway: false,
            is_primary: false,
            friendly_name: "vEthernet (WSL (Hyper-V firewall))",
            description: "Hyper-V Virtual Ethernet Adapter",
        })
        .is_none());

        // Physical Wi-Fi & token boundary checks ("laptop" must NOT match "tap", "fortune" != "tun").
        assert!(classify_vpn_or_tunnel_adapter(&AdapterVpnCandidate {
            if_type: 71,
            is_up: true,
            has_default_gateway: true,
            is_primary: true,
            friendly_name: "Wi-Fi",
            description: "Realtek RTL8852BE WiFi 6 Laptop Adapter",
        })
        .is_none());

        // Generic VPN/tunnel process detection beyond the 4 known apps.
        let procs = vec![
            crate::snapshot::LiveProcessInfo {
                pid: 1,
                creation_time_100ns: 1,
                name: "TurboVPNService.exe".to_string(),
                exe_path: None,
            },
            crate::snapshot::LiveProcessInfo {
                pid: 2,
                creation_time_100ns: 1,
                name: "ProtonVPN.Client.exe".to_string(),
                exe_path: None,
            },
            crate::snapshot::LiveProcessInfo {
                pid: 3,
                creation_time_100ns: 1,
                name: "sing-box.exe".to_string(),
                exe_path: None,
            },
            crate::snapshot::LiveProcessInfo {
                pid: 4,
                creation_time_100ns: 1,
                name: "OpenVPNService.exe".to_string(),
                exe_path: None,
            },
            crate::snapshot::LiveProcessInfo {
                pid: 5,
                creation_time_100ns: 1,
                name: "fortune.exe".to_string(),
                exe_path: None,
            },
            crate::snapshot::LiveProcessInfo {
                pid: 6,
                creation_time_100ns: 1,
                name: "Discord.exe".to_string(),
                exe_path: None,
            },
        ];
        let found = detect_vpn_processes(&procs);
        assert!(found.iter().any(|s| s.contains("TurboVPNService.exe")));
        assert!(found.iter().any(|s| s.contains("ProtonVPN.Client.exe")));
        assert!(found.iter().any(|s| s.contains("sing-box.exe")));
        assert!(found.iter().any(|s| s.contains("OpenVPNService.exe")));
        assert!(!found.iter().any(|s| s.contains("fortune.exe")));
        assert!(!found.iter().any(|s| s.contains("Discord.exe")));
    }

    #[test]
    fn test_is_vpn_service_candidate_matches_display_name_and_skips_protected() {
        assert!(is_vpn_service_candidate(
            "RvControlSvc",
            "Radmin VPN Control Service",
            Some("RvControlSvc.exe"),
        ));
        assert!(is_vpn_service_candidate("Netbird", "Netbird", Some("netbird.exe")));
        assert!(is_vpn_service_candidate(
            "CustomRelaySvc",
            "Game Relay Helper",
            Some("sing-box.exe"),
        ));
        assert!(!is_vpn_service_candidate("vgc", "Vanguard", Some("vgc.exe")));
        assert!(!is_vpn_service_candidate("Dnscache", "DNS Client", Some("svchost.exe")));
        assert!(!is_vpn_service_candidate(
            "WinDefend",
            "Microsoft Defender Antivirus Service",
            Some("MsMpEng.exe"),
        ));
        assert!(!is_vpn_service_candidate(
            "SstpSvc",
            "Secure Socket Tunneling Protocol Service",
            Some("svchost.exe"),
        ));
        assert!(!is_vpn_service_candidate(
            "RasMan",
            "Remote Access Connection Manager",
            Some("svchost.exe"),
        ));
    }

    #[test]
    fn test_classify_bufferbloat_boundaries_and_negative_delta() {
        assert_eq!(classify_bufferbloat(10.0, 39.9), (BufferbloatGrade::Normal, 29.9));
        assert_eq!(classify_bufferbloat(10.0, 40.0), (BufferbloatGrade::Moderate, 30.0));
        assert_eq!(classify_bufferbloat(10.0, 110.0), (BufferbloatGrade::Moderate, 100.0));
        assert_eq!(classify_bufferbloat(10.0, 110.1), (BufferbloatGrade::Severe, 100.1));
        assert_eq!(classify_bufferbloat(25.0, 20.0), (BufferbloatGrade::Normal, 0.0));
    }

    #[test]
    fn test_parse_warp_status_output_order_and_cases() {
        assert_eq!(
            parse_warp_status_output("Status update: Disconnecting\n"),
            WarpState::Disconnecting
        );
        assert_eq!(
            parse_warp_status_output("Status update: Disconnected. Reason: Manual"),
            WarpState::Disconnected
        );
        assert_eq!(
            parse_warp_status_output("status update: connecting"),
            WarpState::Connecting
        );
        assert_eq!(
            parse_warp_status_output("Status update: Connected\nNetwork: healthy"),
            WarpState::Connected
        );
        assert!(matches!(parse_warp_status_output(""), WarpState::Unknown(_)));
        assert!(matches!(
            parse_warp_status_output("something weird"),
            WarpState::Unknown(_)
        ));
    }

    #[test]
    fn test_parse_netsh_wlan_snapshot_and_ab_stats() {
        let sample = "\
    Band                   : 5 GHz\r\n\
    Channel                : 36\r\n\
    Receive rate (Mbps)    : 1201\r\n\
    Transmit rate (Mbps)   : 720.5\r\n\
    Signal                 : 65%\r\n\
    Rssi                   : -78\r\n";
        let snap = parse_netsh_wlan_snapshot(sample).expect("must parse wlan");
        assert_eq!(snap.band_label, "5 GHz");
        assert_eq!(snap.channel, Some(36));
        assert_eq!(snap.signal_percent, Some(65));
        assert_eq!(snap.rssi_dbm, Some(-78));
        assert_eq!(snap.rx_mbps.as_deref(), Some("1201"));

        let stats = compute_ab_stats(&[Some(10.0), Some(20.0), None, Some(30.0)]);
        assert_eq!(stats.samples, 4);
        assert!((stats.avg_ms - 20.0).abs() < 0.01);
        assert!((stats.max_ms - 30.0).abs() < 0.01);
        assert!((stats.jitter_ms - 10.0).abs() < 0.01);
        assert!((stats.loss_pct - 25.0).abs() < 0.01);
    }
}
