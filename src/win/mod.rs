use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::Path;

use windows::Win32::Foundation::{CloseHandle, HANDLE};

pub use crate::analyzer::{AdapterAudit, LinkType, ProcessBandwidth};
pub use crate::snapshot::{
    DnsBackup, FocusModeBackup, LiveProcessInfo, ServiceBackup, SuspendedProcessRecord,
    WifiAutoconfBackup,
};

pub mod adapter;
pub mod etw;
pub mod privilege;
pub mod probe;
pub mod process;
pub mod remediate;

pub use adapter::WinAdapterAuditor;
pub use etw::WinEtwTrafficSource;
pub use privilege::WinPrivilegeManager;
pub use probe::WinNetworkProber;
pub use process::WinProcessEnumerator;
pub use remediate::WinSystemMutator;

/// Transport protocol for an observed remote endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProto {
    Tcp,
    Udp,
}

/// Remote network endpoint associated with a local process ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RemoteEndpoint {
    pub pid: u32,
    pub proto: TransportProto,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

/// Metadata describing an active Windows service retrieved from SCM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningServiceInfo {
    pub name: String,
    pub display_name: String,
    pub pid: u32,
}

/// Backup state returned when applying ActiveStore QoS policies and NLA override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosApplyBackup {
    pub policy_names: Vec<String>,
    pub previous_nla_value: Option<String>,
}

/// Errors produced when starting or managing the ETW kernel network session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwError {
    AccessDenied(String),
    AlreadyRunning,
    SessionFailed(String),
}

impl fmt::Display for EtwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied(msg) => write!(f, "ETW access denied: {msg}"),
            Self::AlreadyRunning => write!(f, "ETW trace session already running"),
            Self::SessionFailed(msg) => write!(f, "ETW session error: {msg}"),
        }
    }
}

impl std::error::Error for EtwError {}

/// Errors returned by Windows system remediation, registry, SCM, COM, or DPAPI operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinMutateError {
    AccessDenied(String),
    ProtectedProcess(String),
    NotFound(String),
    PidMismatch(String),
    InvalidInput(String),
    ComError(String),
    Win32Error { code: u32, context: String },
}

impl fmt::Display for WinMutateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied(msg) => write!(f, "access denied: {msg}"),
            Self::ProtectedProcess(msg) => write!(f, "protected process refused: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::PidMismatch(msg) => write!(f, "PID identity mismatch: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::ComError(msg) => write!(f, "COM/WMI error: {msg}"),
            Self::Win32Error { code, context } => {
                write!(f, "Win32 error {code} ({context})")
            }
        }
    }
}

impl std::error::Error for WinMutateError {}

/// Passive process enumeration trait.
pub trait ProcessEnumerator: Send + Sync {
    fn list_processes(&self) -> io::Result<Vec<LiveProcessInfo>>;
}

/// Active network probing and connection table inspection trait.
pub trait NetworkProber: Send + Sync {
    fn discover_tcp_endpoints(&self, pid: u32) -> io::Result<Vec<RemoteEndpoint>>;
    fn best_interface_for(&self, dest: IpAddr) -> io::Result<u32>;
    fn bounded_traceroute(
        &self,
        dest: IpAddr,
        max_ttl: u8,
    ) -> io::Result<Vec<(u8, Option<IpAddr>, Option<f32>)>>;
    fn ping_once(&self, dest: IpAddr, timeout_ms: u32) -> io::Result<Option<f32>>;
}

/// Network adapter, Wi-Fi radio, and DNS benchmark trait.
pub trait AdapterAuditor: Send + Sync {
    fn audit_active_adapter(&self, if_index: u32) -> io::Result<AdapterAudit>;
    fn benchmark_dns(&self, candidates: &[IpAddr]) -> Vec<(IpAddr, Option<f32>)>;
}

/// Real-time ETW network traffic attribution trait.
pub trait EtwTrafficSource: Send {
    fn start(&mut self) -> Result<(), EtwError>;
    fn snapshot_and_reset_rates(&mut self) -> Vec<ProcessBandwidth>;
    fn recent_udp_endpoints(&self, pid: u32) -> Vec<RemoteEndpoint>;
}

/// System remediation and rollback trait.
pub trait SystemMutator: Send + Sync {
    fn apply_active_qos(
        &self,
        game_exe: &str,
        throttle_exes: &[String],
    ) -> Result<QosApplyBackup, WinMutateError>;
    fn clear_active_qos(
        &self,
        policy_names: &[String],
        previous_nla: Option<&str>,
    ) -> Result<(), WinMutateError>;
    fn pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError>;
    fn restore_services(&self, backups: &[ServiceBackup]) -> Result<(), WinMutateError>;
    /// Enumerates currently running Win32 services (name, display name, PID).
    fn list_running_services(&self) -> Result<Vec<RunningServiceInfo>, WinMutateError> {
        Ok(Vec::new())
    }
    /// Stops the named running services best-effort, returning `(stopped_backups, failed_names)`.
    fn stop_services_best_effort(&self, _names: &[String]) -> (Vec<ServiceBackup>, Vec<String>) {
        (Vec::new(), Vec::new())
    }
    fn lower_process_priority(&self, pid: u32) -> Result<(), WinMutateError>;
    fn suspend_process(
        &self,
        pid: u32,
        creation_time_100ns: u64,
        name: &str,
    ) -> Result<SuspendedProcessRecord, WinMutateError>;
    fn resume_process(&self, rec: &SuspendedProcessRecord) -> Result<(), WinMutateError>;
    fn set_adapter_power_saving(
        &self,
        if_luid: &str,
        disable: bool,
    ) -> Result<Option<(String, String)>, WinMutateError>;
    fn set_adapter_dns(
        &self,
        if_luid: &str,
        dns_servers: &[IpAddr],
    ) -> Result<DnsBackup, WinMutateError>;
    fn restore_adapter_dns(&self, backup: &DnsBackup) -> Result<(), WinMutateError>;
    /// Temporarily toggles Windows WLAN AutoConfig background scanning on the given Wi-Fi GUID.
    fn set_wifi_autoconf(
        &self,
        _interface_guid: &str,
        _enabled: bool,
    ) -> Result<Option<WifiAutoconfBackup>, WinMutateError> {
        Ok(None)
    }
    /// Restores Windows WLAN AutoConfig background scanning from a saved snapshot backup.
    fn restore_wifi_autoconf(&self, _backup: &WifiAutoconfBackup) -> Result<(), WinMutateError> {
        Ok(())
    }
    /// Temporarily activates Game Focus Mode (High Performance power plan, PCIe ASPM off on AC,
    /// and `NetworkThrottlingIndex = 0xFFFFFFFF`), returning a backup for exact rollback.
    fn apply_focus_mode(&self) -> Result<Option<FocusModeBackup>, WinMutateError> {
        Ok(None)
    }
    /// Restores the saved Power Plan and `NetworkThrottlingIndex` from Focus Mode.
    fn restore_focus_mode(&self, _backup: &FocusModeBackup) -> Result<(), WinMutateError> {
        Ok(())
    }
}

/// Privilege inspection, Task Scheduler auto-start, and DPAPI secret storage trait.
pub trait PrivilegeManager: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn install_autostart_task(&self, exe_path: &Path) -> Result<(), WinMutateError>;
    fn remove_autostart_task(&self) -> Result<(), WinMutateError>;
    fn is_autostart_installed(&self) -> bool;
    fn dpapi_encrypt(&self, plain: &str) -> Result<String, WinMutateError>;
    fn dpapi_decrypt(&self, b64: &str) -> Result<String, WinMutateError>;
}

/// RAII wrapper for a Win32 `HANDLE` that closes via `CloseHandle` on drop.
pub(crate) struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: Handle was returned by a Win32 API and is owned solely by this wrapper.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) unsafe fn read_wide_ptr(ptr: *const u16, max_units: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < max_units {
        // SAFETY: Caller guarantees `ptr` points to a readable NUL-terminated buffer within `max_units`.
        let unit = unsafe { *ptr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `ptr` is valid for `len` u16 units as bounded above.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

pub(crate) fn exe_basename(name: &str) -> &str {
    name.trim().rsplit(['\\', '/']).next().unwrap_or(name).trim()
}
