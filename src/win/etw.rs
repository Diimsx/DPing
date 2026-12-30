use std::collections::HashMap;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, ProcessTrace, StartTraceW,
    WNODE_FLAG_TRACED_GUID,
};
use windows::core::{GUID, PWSTR};

use super::process::WinProcessEnumerator;
use super::{
    EtwError, EtwTrafficSource, ProcessBandwidth, ProcessEnumerator, RemoteEndpoint,
    TransportProto, to_wide_null,
};

/// `Microsoft-Windows-Kernel-Network` ETW provider GUID: `{7dd42a49-5329-4832-8dfd-43d979153a88}`.
const KERNEL_NETWORK_PROVIDER_GUID: GUID =
    GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const SESSION_NAME: &str = "DPingKernelNetworkTrace";
const TRACE_LEVEL_INFORMATION: u8 = 4;
const MAX_RECENT_UDP_PER_PID: usize = 64;
const UDP_FLOW_ACTIVE_WINDOW: Duration = Duration::from_secs(10);
const UDP_FLOW_PRUNE_AGE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedNetworkEvent {
    pub pid: u32,
    pub proto: TransportProto,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub is_send: bool,
    pub byte_len: u64,
}

#[derive(Debug, Default)]
struct PidCounters {
    tx_bytes: u64,
    rx_bytes: u64,
}

#[derive(Debug, Clone)]
struct UdpFlowStats {
    bytes: u64,
    packets: u64,
    last_seen: Instant,
}

#[derive(Debug)]
struct EtwAccumulator {
    counters: HashMap<u32, PidCounters>,
    udp_flows: HashMap<(u32, IpAddr, u16), UdpFlowStats>,
    last_snapshot: Instant,
}

impl Default for EtwAccumulator {
    fn default() -> Self {
        Self {
            counters: HashMap::new(),
            udp_flows: HashMap::new(),
            last_snapshot: Instant::now(),
        }
    }
}

fn udp_port_priority_tier(port: u16) -> u8 {
    match port {
        53 | 123 | 137 | 138 | 1900 | 5353 | 5355 => 0,
        443 => 1,
        _ => 2,
    }
}

fn record_udp_flow(
    flows: &mut HashMap<(u32, IpAddr, u16), UdpFlowStats>,
    pid: u32,
    remote_ip: IpAddr,
    remote_port: u16,
    byte_len: u64,
    now: Instant,
) {
    if remote_port == 0 || remote_ip.is_loopback() || remote_ip.is_unspecified() {
        return;
    }
    let key = (pid, remote_ip, remote_port);
    if let Some(stats) = flows.get_mut(&key) {
        stats.bytes = stats.bytes.saturating_add(byte_len);
        stats.packets = stats.packets.saturating_add(1);
        stats.last_seen = now;
        return;
    }

    let pid_count = flows.keys().filter(|(p, _, _)| *p == pid).count();
    if pid_count >= MAX_RECENT_UDP_PER_PID {
        if let Some(evict_key) = flows
            .iter()
            .filter(|((p, _, _), _)| *p == pid)
            .min_by_key(|(_, st)| (st.last_seen, st.bytes))
            .map(|(k, _)| *k)
        {
            flows.remove(&evict_key);
        }
    }

    flows.insert(
        key,
        UdpFlowStats {
            bytes: byte_len,
            packets: 1,
            last_seen: now,
        },
    );
}

fn select_ranked_udp_endpoints(
    flows: &HashMap<(u32, IpAddr, u16), UdpFlowStats>,
    pid: u32,
    now: Instant,
    max_age: Duration,
) -> Vec<RemoteEndpoint> {
    let mut matched: Vec<(RemoteEndpoint, u8, u64, u64)> = flows
        .iter()
        .filter(|((p, _, _), st)| *p == pid && now.duration_since(st.last_seen) <= max_age)
        .map(|((_, ip, port), st)| {
            (
                RemoteEndpoint {
                    pid,
                    proto: TransportProto::Udp,
                    remote_ip: *ip,
                    remote_port: *port,
                },
                udp_port_priority_tier(*port),
                st.bytes,
                st.packets,
            )
        })
        .collect();

    matched.sort_by(|a, b| (b.1, b.2, b.3).cmp(&(a.1, a.2, a.3)));
    matched.into_iter().map(|(ep, _, _, _)| ep).collect()
}

/// Parses `Microsoft-Windows-Kernel-Network` TCP/UDP IPv4 and IPv6 event payloads.
pub(crate) fn parse_kernel_network_event(
    event_id: u16,
    header_pid: u32,
    user_data: &[u8],
) -> Option<ParsedNetworkEvent> {
    // Event IDs for Microsoft-Windows-Kernel-Network:
    // IPv4 TCP: 10 (Send), 11 (Recv) | IPv4 UDP: 42 (Send), 43 (Recv)
    // IPv6 TCP: 26 (Send), 27 (Recv) | IPv6 UDP: 58 (Send), 59 (Recv)
    let (proto, is_send, is_v6) = match event_id {
        10 => (TransportProto::Tcp, true, false),
        11 => (TransportProto::Tcp, false, false),
        42 => (TransportProto::Udp, true, false),
        43 => (TransportProto::Udp, false, false),
        26 => (TransportProto::Tcp, true, true),
        27 => (TransportProto::Tcp, false, true),
        58 => (TransportProto::Udp, true, true),
        59 => (TransportProto::Udp, false, true),
        _ => return None,
    };

    if !is_v6 {
        // IPv4 payload minimum layout:
        // [0..4] PID, [4..8] size, [8..12] daddr, [12..16] saddr, [16..18] dport, [18..20] sport
        if user_data.len() < 20 {
            return None;
        }
        let payload_pid = u32::from_le_bytes(user_data[0..4].try_into().ok()?);
        let pid = if payload_pid != 0 { payload_pid } else { header_pid };
        let size = u32::from_le_bytes(user_data[4..8].try_into().ok()?) as u64;

        let (remote_ip, remote_port) = if is_send {
            let ip = Ipv4Addr::new(user_data[8], user_data[9], user_data[10], user_data[11]);
            let port = u16::from_be_bytes([user_data[16], user_data[17]]);
            (IpAddr::V4(ip), port)
        } else {
            let ip = Ipv4Addr::new(user_data[12], user_data[13], user_data[14], user_data[15]);
            let port = u16::from_be_bytes([user_data[18], user_data[19]]);
            (IpAddr::V4(ip), port)
        };

        Some(ParsedNetworkEvent {
            pid,
            proto,
            remote_ip,
            remote_port,
            is_send,
            byte_len: size,
        })
    } else {
        // IPv6 payload minimum layout:
        // [0..4] PID, [4..8] size, [8..24] daddr, [24..40] saddr, [40..42] dport, [42..44] sport
        if user_data.len() < 44 {
            return None;
        }
        let payload_pid = u32::from_le_bytes(user_data[0..4].try_into().ok()?);
        let pid = if payload_pid != 0 { payload_pid } else { header_pid };
        let size = u32::from_le_bytes(user_data[4..8].try_into().ok()?) as u64;

        let (remote_ip, remote_port) = if is_send {
            let octets: [u8; 16] = user_data[8..24].try_into().ok()?;
            let port = u16::from_be_bytes([user_data[40], user_data[41]]);
            (IpAddr::V6(Ipv6Addr::from(octets)), port)
        } else {
            let octets: [u8; 16] = user_data[24..40].try_into().ok()?;
            let port = u16::from_be_bytes([user_data[42], user_data[43]]);
            (IpAddr::V6(Ipv6Addr::from(octets)), port)
        };

        Some(ParsedNetworkEvent {
            pid,
            proto,
            remote_ip,
            remote_port,
            is_send,
            byte_len: size,
        })
    }
}

pub struct WinEtwTrafficSource {
    state: Arc<Mutex<EtwAccumulator>>,
    session_handle: Option<u64>,
    process_handle: Option<u64>,
    reader_thread: Option<JoinHandle<()>>,
    pid_names: HashMap<u32, String>,
}

impl Default for WinEtwTrafficSource {
    fn default() -> Self {
        Self::new()
    }
}

impl WinEtwTrafficSource {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(EtwAccumulator::default())),
            session_handle: None,
            process_handle: None,
            reader_thread: None,
            pid_names: HashMap::new(),
        }
    }

    pub fn stop(&mut self) {
        if let Some(sess_h) = self.session_handle.take() {
            let mut props_buf = build_trace_properties_buf(SESSION_NAME);
            let props_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
            let w_name = to_wide_null(SESSION_NAME);
            // SAFETY: Stops the real-time ETW trace session owned by DPing so ProcessTrace flushes and exits.
            unsafe {
                let _ = ControlTraceW(
                    CONTROLTRACE_HANDLE { Value: sess_h },
                    windows::core::PCWSTR(w_name.as_ptr()),
                    props_ptr,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
        }
        if let Some(proc_h) = self.process_handle.take() {
            // SAFETY: Valid trace consumer handle opened by `OpenTraceW`.
            unsafe {
                let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: proc_h });
            }
        }
        if let Some(thread) = self.reader_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for WinEtwTrafficSource {
    fn drop(&mut self) {
        self.stop();
    }
}

fn build_trace_properties_buf(session_name: &str) -> Vec<u64> {
    let name_bytes = (session_name.encode_utf16().count() + 1) * size_of::<u16>();
    let total_size = size_of::<EVENT_TRACE_PROPERTIES>() + name_bytes;
    let words = total_size.div_ceil(size_of::<u64>()).max(1);
    let mut buf = vec![0u64; words];
    // SAFETY: `Vec<u64>` is 8-byte aligned (>= `align_of::<EVENT_TRACE_PROPERTIES>()`) and zero-initialized.
    let props = unsafe { &mut *(buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>()) };
    props.Wnode.BufferSize = (words * size_of::<u64>()) as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1; // QPC clock resolution
    props.BufferSize = 64;
    props.MinimumBuffers = 2;
    props.MaximumBuffers = 16;
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.FlushTimer = 1;
    props.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    buf
}

unsafe extern "system" fn etw_event_record_callback(event_record: *mut EVENT_RECORD) {
    if event_record.is_null() {
        return;
    }
    // SAFETY: Non-null `EVENT_RECORD` pointer supplied by ETW `ProcessTrace`.
    let record = unsafe { &*event_record };
    if record.UserContext.is_null() || record.UserData.is_null() || record.UserDataLength == 0 {
        return;
    }

    // SAFETY: `UserData` and `UserDataLength` are provided by ETW for the duration of this callback.
    let data = unsafe {
        std::slice::from_raw_parts(record.UserData.cast::<u8>(), record.UserDataLength as usize)
    };
    let Some(parsed) = parse_kernel_network_event(
        record.EventHeader.EventDescriptor.Id,
        record.EventHeader.ProcessId,
        data,
    ) else {
        return;
    };

    // SAFETY: `UserContext` points to a leaked `Arc::into_raw` kept alive until `ProcessTrace` exits.
    let state_arc = unsafe { &*(record.UserContext.cast::<Mutex<EtwAccumulator>>()) };
    if let Ok(mut guard) = state_arc.lock() {
        let entry = guard.counters.entry(parsed.pid).or_default();
        if parsed.is_send {
            entry.tx_bytes = entry.tx_bytes.saturating_add(parsed.byte_len);
        } else {
            entry.rx_bytes = entry.rx_bytes.saturating_add(parsed.byte_len);
        }

        if parsed.proto == TransportProto::Udp && parsed.remote_port != 0 {
            record_udp_flow(
                &mut guard.udp_flows,
                parsed.pid,
                parsed.remote_ip,
                parsed.remote_port,
                parsed.byte_len,
                Instant::now(),
            );
        }
    }
}

impl EtwTrafficSource for WinEtwTrafficSource {
    fn start(&mut self) -> Result<(), EtwError> {
        if self.session_handle.is_some() {
            return Err(EtwError::AlreadyRunning);
        }

        let w_name = to_wide_null(SESSION_NAME);

        // Clean up any orphaned session from an earlier crash before starting.
        let mut cleanup_buf = build_trace_properties_buf(SESSION_NAME);
        unsafe {
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                windows::core::PCWSTR(w_name.as_ptr()),
                cleanup_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                EVENT_TRACE_CONTROL_STOP,
            );
        }

        let mut props_buf = build_trace_properties_buf(SESSION_NAME);
        let mut session_handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: `props_buf` holds valid `EVENT_TRACE_PROPERTIES` with logger name space.
        let start_err = unsafe {
            StartTraceW(
                &mut session_handle,
                windows::core::PCWSTR(w_name.as_ptr()),
                props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            )
        };
        if start_err == ERROR_ACCESS_DENIED {
            return Err(EtwError::AccessDenied(
                "administrator privileges required for Kernel-Network ETW trace".to_string(),
            ));
        }
        if start_err == ERROR_ALREADY_EXISTS {
            return Err(EtwError::AlreadyRunning);
        }
        if start_err != WIN32_ERROR(0) {
            return Err(EtwError::SessionFailed(format!(
                "StartTraceW failed with Win32 error {}",
                start_err.0
            )));
        }

        let enable_params = ENABLE_TRACE_PARAMETERS {
            Version: 2,
            ..Default::default()
        };
        // SAFETY: `session_handle` was opened by `StartTraceW`.
        let en_err = unsafe {
            EnableTraceEx2(
                session_handle,
                &KERNEL_NETWORK_PROVIDER_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION,
                0x30, // KERNEL_NETWORK_KEYWORD_IPV4 | KERNEL_NETWORK_KEYWORD_IPV6
                0,
                0,
                Some(&enable_params),
            )
        };
        if en_err != WIN32_ERROR(0) {
            unsafe {
                let _ = ControlTraceW(
                    session_handle,
                    windows::core::PCWSTR(w_name.as_ptr()),
                    props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            if en_err == ERROR_ACCESS_DENIED {
                return Err(EtwError::AccessDenied(
                    "EnableTraceEx2 access denied".to_string(),
                ));
            }
            return Err(EtwError::SessionFailed(format!(
                "EnableTraceEx2 failed with Win32 error {}",
                en_err.0
            )));
        }

        let context_arc = Arc::clone(&self.state);
        let context_ptr = Arc::into_raw(context_arc) as *mut core::ffi::c_void;
        let mut w_logger_name = to_wide_null(SESSION_NAME);

        let mut logfile = EVENT_TRACE_LOGFILEW::default();
        logfile.LoggerName = PWSTR(w_logger_name.as_mut_ptr());
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);
        logfile.Context = context_ptr;

        // SAFETY: `logfile` references live `w_logger_name` and `context_ptr`.
        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == u64::MAX {
            // Reclaim leaked Arc on error before returning.
            unsafe {
                let _ = Arc::from_raw(context_ptr.cast::<Mutex<EtwAccumulator>>());
                let _ = ControlTraceW(
                    session_handle,
                    windows::core::PCWSTR(w_name.as_ptr()),
                    props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err(EtwError::SessionFailed(
                "OpenTraceW returned INVALID_PROCESSTRACE_HANDLE".to_string(),
            ));
        }

        self.session_handle = Some(session_handle.Value);
        self.process_handle = Some(trace_handle.Value);

        let raw_ctx_addr = context_ptr as usize;
        let handle_val = trace_handle.Value;
        let join = match thread::Builder::new()
            .name("dping-etw-reader".to_string())
            .spawn(move || {
                let handles = [PROCESSTRACE_HANDLE { Value: handle_val }];
                // SAFETY: `ProcessTrace` runs until `CloseTrace` or `ControlTraceW(STOP)` is called.
                unsafe {
                    let _ = ProcessTrace(&handles, None, None);
                    // Reclaim the Arc reference passed into `EVENT_TRACE_LOGFILEW::Context`.
                    let _ = Arc::from_raw(raw_ctx_addr as *const Mutex<EtwAccumulator>);
                }
            }) {
            Ok(j) => j,
            Err(e) => {
                self.stop();
                // SAFETY: Thread never started, so reclaim the Arc reference passed to `EVENT_TRACE_LOGFILEW::Context`.
                unsafe {
                    let _ = Arc::from_raw(raw_ctx_addr as *const Mutex<EtwAccumulator>);
                }
                return Err(EtwError::SessionFailed(format!(
                    "failed to spawn ETW thread: {e}"
                )));
            }
        };

        self.reader_thread = Some(join);
        Ok(())
    }

    fn snapshot_and_reset_rates(&mut self) -> Vec<ProcessBandwidth> {
        if let Ok(procs) = WinProcessEnumerator.list_processes() {
            for p in procs {
                if !p.name.is_empty() {
                    self.pid_names.insert(p.pid, p.name);
                }
            }
        }

        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let now = Instant::now();
        let elapsed_secs = now
            .duration_since(guard.last_snapshot)
            .as_secs_f64()
            .max(0.1);
        guard.last_snapshot = now;

        let drained: Vec<(u32, PidCounters)> = guard.counters.drain().collect();
        guard
            .udp_flows
            .retain(|_, st| now.duration_since(st.last_seen) <= UDP_FLOW_PRUNE_AGE);
        drop(guard);

        let mut out = Vec::with_capacity(drained.len());
        for (pid, cnt) in drained {
            if cnt.tx_bytes == 0 && cnt.rx_bytes == 0 {
                continue;
            }
            let name = self
                .pid_names
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| format!("pid-{pid}"));
            out.push(ProcessBandwidth {
                pid,
                name,
                tx_bytes_per_sec: (cnt.tx_bytes as f64 / elapsed_secs).round() as u64,
                rx_bytes_per_sec: (cnt.rx_bytes as f64 / elapsed_secs).round() as u64,
            });
        }
        out
    }

    fn recent_udp_endpoints(&self, pid: u32) -> Vec<RemoteEndpoint> {
        let Ok(guard) = self.state.lock() else {
            return Vec::new();
        };
        select_ranked_udp_endpoints(&guard.udp_flows, pid, Instant::now(), UDP_FLOW_ACTIVE_WINDOW)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_etw_ipv4_udp_event_parser_decodes_pid_and_remote_addr() {
        // Synthetic Microsoft-Windows-Kernel-Network Event ID 42 (UDPIPv4 Send):
        // [0..4]   PID = 4242 (LE)
        // [4..8]   size = 1350 (LE)
        // [8..12]  daddr = 103.21.244.10 (network byte order)
        // [12..16] saddr = 192.168.1.50 (network byte order)
        // [16..18] dport = 27015 (big-endian)
        // [18..20] sport = 55123 (big-endian)
        let mut payload = Vec::new();
        payload.extend_from_slice(&4242u32.to_le_bytes());
        payload.extend_from_slice(&1350u32.to_le_bytes());
        payload.extend_from_slice(&[103, 21, 244, 10]);
        payload.extend_from_slice(&[192, 168, 1, 50]);
        payload.extend_from_slice(&27015u16.to_be_bytes());
        payload.extend_from_slice(&55123u16.to_be_bytes());

        let parsed = parse_kernel_network_event(42, 0, &payload)
            .expect("synthetic IPv4 UDP Send event should parse");
        assert_eq!(parsed.pid, 4242);
        assert_eq!(parsed.proto, TransportProto::Udp);
        assert_eq!(parsed.remote_ip, IpAddr::V4(Ipv4Addr::new(103, 21, 244, 10)));
        assert_eq!(parsed.remote_port, 27015);
        assert!(parsed.is_send);
        assert_eq!(parsed.byte_len, 1350);

        let ep = RemoteEndpoint {
            pid: parsed.pid,
            proto: parsed.proto,
            remote_ip: parsed.remote_ip,
            remote_port: parsed.remote_port,
        };
        assert_eq!(ep.remote_port, 27015);
    }

    #[test]
    fn test_etw_ipv4_udp_recv_ipv6_and_truncated_payloads() {
        // Event ID 43 (UDPIPv4 Recv): remote peer is saddr/sport.
        let mut recv_payload = Vec::new();
        recv_payload.extend_from_slice(&0u32.to_le_bytes()); // PID 0 falls back to header_pid
        recv_payload.extend_from_slice(&512u32.to_le_bytes());
        recv_payload.extend_from_slice(&[192, 168, 1, 50]); // local daddr
        recv_payload.extend_from_slice(&[1, 1, 1, 1]); // remote saddr
        recv_payload.extend_from_slice(&55123u16.to_be_bytes());
        recv_payload.extend_from_slice(&53u16.to_be_bytes());

        let parsed = parse_kernel_network_event(43, 8888, &recv_payload)
            .expect("UDP IPv4 Recv event should parse");
        assert_eq!(parsed.pid, 8888);
        assert_eq!(parsed.remote_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(parsed.remote_port, 53);
        assert!(!parsed.is_send);
        assert_eq!(parsed.byte_len, 512);

        // Truncated payload must return None cleanly.
        assert!(parse_kernel_network_event(42, 1, &recv_payload[..10]).is_none());
        // Unknown event ID must return None cleanly.
        assert!(parse_kernel_network_event(999, 1, &recv_payload).is_none());
    }

    #[test]
    fn test_udp_flow_ranking_prefers_busy_game_udp_over_dns_and_quic_443() {
        let now = Instant::now();
        let mut flows = HashMap::new();
        // DNS traffic (huge bytes shouldn't beat real game port)
        record_udp_flow(&mut flows, 42, "1.1.1.1".parse().unwrap(), 53, 500_000, now);
        // Cloudflare QUIC/443 lobby telemetry
        record_udp_flow(&mut flows, 42, "104.16.10.20".parse().unwrap(), 443, 250_000, now);
        // Voice UDP (low bandwidth)
        record_udp_flow(&mut flows, 42, "198.51.100.10".parse().unwrap(), 50000, 4_000, now);
        // Real Valorant match server UDP (high bandwidth)
        record_udp_flow(&mut flows, 42, "198.51.100.77".parse().unwrap(), 7001, 45_000, now);
        // Stale flow (>10s old) must be filtered out
        record_udp_flow(
            &mut flows,
            42,
            "203.0.113.99".parse().unwrap(),
            7002,
            999_999,
            now - Duration::from_secs(15),
        );

        let ranked = select_ranked_udp_endpoints(&flows, 42, now, UDP_FLOW_ACTIVE_WINDOW);
        assert_eq!(ranked.len(), 4);
        assert_eq!(ranked[0].remote_ip, "198.51.100.77".parse::<IpAddr>().unwrap());
        assert_eq!(ranked[0].remote_port, 7001);
        assert_eq!(ranked[1].remote_ip, "198.51.100.10".parse::<IpAddr>().unwrap());
        assert_eq!(ranked[2].remote_port, 443);
        assert_eq!(ranked[3].remote_port, 53);
    }

    #[test]
    fn test_build_trace_properties_buf_aligned_for_event_trace_properties() {
        let align = std::mem::align_of::<EVENT_TRACE_PROPERTIES>();
        let min_size = size_of::<EVENT_TRACE_PROPERTIES>()
            + (SESSION_NAME.encode_utf16().count() + 1) * size_of::<u16>();
        let mut hold = Vec::new();
        for i in 0..64 {
            // Allocate odd-sized buffers to nudge Vec<u8> allocator off 8-byte alignment if unaligned.
            hold.push(vec![1u8; (i % 7) + 1]);
            let buf = build_trace_properties_buf(SESSION_NAME);
            assert_eq!(
                (buf.as_ptr() as usize) % align,
                0,
                "EVENT_TRACE_PROPERTIES buffer must be {align}-byte aligned (iteration {i})"
            );
            assert!(buf.len() * std::mem::size_of_val(&buf[0]) >= min_size);
        }
        drop(hold);
    }
}
