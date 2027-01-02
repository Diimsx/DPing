use std::ffi::c_void;
use std::fmt;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING,
    ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HLOCAL, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_SHARE_MODE, FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, ResetEvent, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject,
};

use crate::config::AppConfig;
use crate::engine::EngineStatusSnapshot;
use crate::win::{OwnedHandle, read_wide_ptr, to_wide_null};

/// Default Windows Named Pipe path for daemon <-> UI communication.
pub const DPING_PIPE_NAME: &str = r"\\.\pipe\DPingDaemon";

/// Maximum serialized JSON frame size accepted on the local Named Pipe (4 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

const PIPE_BUFFER_BYTES: u32 = 65_536;
const PIPE_DEFAULT_TIMEOUT_MS: u32 = 5_000;
const PIPE_CLIENT_MAX_RETRIES: usize = 5;
const PIPE_CLIENT_RETRY_WAIT_MS: u32 = 1_000;
const PIPE_ACCEPT_POLL_MS: u32 = 500;
const PIPE_IO_TIMEOUT_MS: u32 = 5_000;
const MAX_IPC_WORKERS: usize = 8;

/// Request messages sent from `dping.exe --ui` to the tray daemon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IpcRequest {
    GetStatus,
    UpdateConfig(AppConfig),
    SubmitAdminTicket,
    RequestAiConsult { prompt_note: Option<String> },
    SendChatMessage {
        history: Vec<crate::integrations::ChatTurn>,
        message: String,
    },
    ToggleAutostart(bool),
    DisableDetectedVpns,
    RestoreDisabledVpns,
    ApplyDnsOverride { servers: Vec<String> },
    RestoreDnsOverride,
    ShutdownDaemon,
}

/// Response messages returned by the tray daemon over Named Pipe IPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IpcResponse {
    Status(EngineStatusSnapshot),
    ConfigUpdated,
    AiReply(String),
    ChatReply(String),
    TicketSubmitted,
    AutostartUpdated(bool),
    VpnActionResult(String),
    DnsActionResult(String),
    Error(String),
    Ack,
}

/// Errors produced by the Named Pipe IPC server or client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    InvalidPipeName(String),
    FrameTooLarge(usize),
    Serialization(String),
    SecurityDescriptor(String),
    ConnectionFailed(String),
    Io(String),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPipeName(msg) => write!(f, "nama pipe tidak valid: {msg}"),
            Self::FrameTooLarge(len) => write!(f, "ukuran pesan IPC melebihi batas: {len} byte"),
            Self::Serialization(msg) => write!(f, "kesalahan serialisasi IPC: {msg}"),
            Self::SecurityDescriptor(msg) => write!(f, "gagal mengatur izin pipe IPC: {msg}"),
            Self::ConnectionFailed(msg) => write!(f, "gagal terhubung ke layanan DPing: {msg}"),
            Self::Io(msg) => write!(f, "kesalahan I/O pipe IPC: {msg}"),
        }
    }
}

impl std::error::Error for IpcError {}

/// Send+Sync wrapper around an owned Win32 event `HANDLE` used for waking the pipe accept loop.
struct SharedEventHandle(OwnedHandle);

// SAFETY: Win32 event kernel objects are thread-safe and `SetEvent` / `WaitForMultipleObjects` /
// `CloseHandle` may be called across threads without data races.
unsafe impl Send for SharedEventHandle {}
// SAFETY: Same rationale as `Send` above; kernel event handle synchronization is atomic in the OS.
unsafe impl Sync for SharedEventHandle {}

impl SharedEventHandle {
    fn create_manual_reset() -> Result<Self, IpcError> {
        // SAFETY: Creating an unnamed manual-reset event initialized to nonsignaled.
        let handle = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| IpcError::Io(format!("CreateEventW gagal: {e}")))?;
        Ok(Self(OwnedHandle(handle)))
    }

    fn signal(&self) {
        // SAFETY: `self.0.0` is a valid event handle owned by this wrapper.
        unsafe {
            let _ = SetEvent(self.0.0);
        }
    }

    fn raw(&self) -> HANDLE {
        self.0.0
    }
}

struct LocalAllocPtrGuard(*mut c_void);

impl Drop for LocalAllocPtrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Pointer was allocated by `ConvertSidToStringSidW` or
            // `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

struct PipeSecurityDescriptor {
    raw: PSECURITY_DESCRIPTOR,
    _guard: LocalAllocPtrGuard,
}

// SAFETY: `raw` is an immutable self-relative Windows security descriptor allocated by
// `ConvertStringSecurityDescriptorToSecurityDescriptorW` and freed once on drop via `LocalFree`.
unsafe impl Send for PipeSecurityDescriptor {}

impl PipeSecurityDescriptor {
    fn as_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.raw.0,
            bInheritHandle: false.into(),
        }
    }
}

fn validate_pipe_name(pipe_name: &str) -> Result<(), IpcError> {
    const PREFIX: &str = r"\\.\pipe\";
    if !pipe_name.starts_with(PREFIX) {
        return Err(IpcError::InvalidPipeName(
            "harus diawali \\\\.\\pipe\\".to_string(),
        ));
    }
    let suffix = &pipe_name[PREFIX.len()..];
    if suffix.is_empty() || suffix.contains('\\') || suffix.contains('\0') || suffix.len() > 240 {
        return Err(IpcError::InvalidPipeName(
            "nama akhir pipe kosong, terlalu panjang, atau mengandung karakter terlarang".to_string(),
        ));
    }
    Ok(())
}

fn current_user_sid_string() -> Result<String, IpcError> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `OpenProcessToken` opens our token for query.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| IpcError::SecurityDescriptor(format!("OpenProcessToken gagal: {e}")))?;
    let token_guard = OwnedHandle(token);

    let mut needed = 0u32;
    // SAFETY: Querying required buffer length for `TokenUser` with empty output pointer.
    let first = unsafe { GetTokenInformation(token_guard.0, TokenUser, None, 0, &mut needed) };
    if let Err(err) = first {
        let code = (err.code().0 as u32) & 0xFFFF;
        if code != ERROR_INSUFFICIENT_BUFFER.0 || needed == 0 {
            return Err(IpcError::SecurityDescriptor(format!(
                "GetTokenInformation(size) gagal: {err}"
            )));
        }
    }

    // Use u64 backing store so `TOKEN_USER` alignment is guaranteed.
    let words = (needed as usize).div_ceil(size_of::<u64>()).max(1);
    let mut buf = vec![0u64; words];
    // SAFETY: `buf` is aligned for `TOKEN_USER` and at least `needed` bytes long.
    unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenUser,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            (buf.len() * size_of::<u64>()) as u32,
            &mut needed,
        )
    }
    .map_err(|e| IpcError::SecurityDescriptor(format!("GetTokenInformation gagal: {e}")))?;

    // SAFETY: `GetTokenInformation(TokenUser)` populated a valid `TOKEN_USER` header in `buf`.
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_pwstr = PWSTR::null();
    // SAFETY: `token_user.User.Sid` points inside `buf` for the duration of this call.
    unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) }
        .map_err(|e| IpcError::SecurityDescriptor(format!("ConvertSidToStringSidW gagal: {e}")))?;
    let _sid_guard = LocalAllocPtrGuard(sid_pwstr.0.cast::<c_void>());

    // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
    let sid = unsafe { read_wide_ptr(sid_pwstr.0, 256) };
    if sid.is_empty() {
        return Err(IpcError::SecurityDescriptor(
            "SID pengguna saat ini kosong".to_string(),
        ));
    }
    Ok(sid)
}

fn build_restricted_pipe_sd() -> Result<PipeSecurityDescriptor, IpcError> {
    let user_sid = current_user_sid_string()?;
    // Protected DACL granting full access only to SYSTEM, Builtin Administrators, and the current user.
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user_sid})");
    let sddl_wide = to_wide_null(&sddl);

    let mut raw_sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: Converts valid NUL-terminated SDDL string to self-relative SD allocated by LocalAlloc.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut raw_sd,
            None,
        )
    }
    .map_err(|e| {
        IpcError::SecurityDescriptor(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW gagal: {e}"
        ))
    })?;

    Ok(PipeSecurityDescriptor {
        raw: raw_sd,
        _guard: LocalAllocPtrGuard(raw_sd.0),
    })
}

fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcError> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| IpcError::Serialization(format!("gagal encode JSON: {e}")))?;
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(payload.len()));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn validate_frame_len(len: usize) -> Result<(), IpcError> {
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(len));
    }
    Ok(())
}

fn cancel_and_wait(pipe: HANDLE, ov: &mut OVERLAPPED) {
    // SAFETY: Cancels the pending overlapped I/O tied to `ov` and drains completion so `ov`
    // is safe to drop without dangling kernel writeback.
    unsafe {
        let _ = CancelIoEx(pipe, Some(ov));
        let mut transferred = 0u32;
        let _ = GetOverlappedResult(pipe, ov, &mut transferred, true);
    }
}

fn read_exact_overlapped(
    pipe: HANDLE,
    dst: &mut [u8],
    shutdown_flag: &AtomicBool,
    shutdown_event: HANDLE,
) -> Result<(), IpcError> {
    let io_event = SharedEventHandle::create_manual_reset()?;
    let mut offset = 0usize;

    while offset < dst.len() {
        // SAFETY: Ensure manual-reset event starts nonsignaled before each overlapped read.
        unsafe {
            let _ = ResetEvent(io_event.raw());
        }
        let mut ov = OVERLAPPED {
            hEvent: io_event.raw(),
            ..OVERLAPPED::default()
        };
        let chunk = &mut dst[offset..];
        let mut read_now = 0u32;

        // SAFETY: `pipe` is opened with `FILE_FLAG_OVERLAPPED`, `chunk` and `ov` stay valid until
        // the overlapped operation completes or is cancelled via `cancel_and_wait`.
        let res = unsafe { ReadFile(pipe, Some(chunk), Some(&mut read_now), Some(&mut ov)) };
        let transferred = match res {
            Ok(()) => {
                if read_now > 0 {
                    read_now
                } else {
                    let mut done = 0u32;
                    // SAFETY: Completion signaled synchronously; retrieve exact byte count.
                    unsafe { GetOverlappedResult(pipe, &ov, &mut done, false) }
                        .map_err(|e| IpcError::Io(format!("GetOverlappedResult(read) gagal: {e}")))?;
                    done
                }
            }
            Err(err) => {
                let code = (err.code().0 as u32) & 0xFFFF;
                if code == ERROR_IO_PENDING.0 {
                    let handles = [io_event.raw(), shutdown_event];
                    // SAFETY: Waiting on valid event handles until I/O finishes, shutdown, or timeout.
                    let wait = unsafe { WaitForMultipleObjects(&handles, false, PIPE_IO_TIMEOUT_MS) };
                    if wait == WAIT_OBJECT_0 {
                        let mut done = 0u32;
                        // SAFETY: `io_event` signaled completion of `ov`.
                        unsafe { GetOverlappedResult(pipe, &ov, &mut done, false) }.map_err(|e| {
                            IpcError::Io(format!("baca pipe gagal setelah pending: {e}"))
                        })?;
                        done
                    } else {
                        cancel_and_wait(pipe, &mut ov);
                        if shutdown_flag.load(Ordering::SeqCst) {
                            return Err(IpcError::ConnectionFailed("server sedang ditutup".to_string()));
                        }
                        return Err(IpcError::Io("batas waktu baca pipe habis".to_string()));
                    }
                } else if code == ERROR_BROKEN_PIPE.0 || code == ERROR_NO_DATA.0 {
                    return Err(IpcError::Io("koneksi pipe terputus saat membaca".to_string()));
                } else {
                    return Err(IpcError::Io(format!("ReadFile gagal: {err}")));
                }
            }
        };

        if transferred == 0 {
            return Err(IpcError::Io("EOF tak terduga saat membaca pipe".to_string()));
        }
        offset += transferred as usize;
    }

    Ok(())
}

fn write_all_overlapped(
    pipe: HANDLE,
    src: &[u8],
    shutdown_flag: &AtomicBool,
    shutdown_event: HANDLE,
) -> Result<(), IpcError> {
    let io_event = SharedEventHandle::create_manual_reset()?;
    let mut offset = 0usize;

    while offset < src.len() {
        // SAFETY: Ensure manual-reset event starts nonsignaled before each overlapped write.
        unsafe {
            let _ = ResetEvent(io_event.raw());
        }
        let mut ov = OVERLAPPED {
            hEvent: io_event.raw(),
            ..OVERLAPPED::default()
        };
        let chunk = &src[offset..];
        let mut written_now = 0u32;

        // SAFETY: `pipe` is opened with `FILE_FLAG_OVERLAPPED`, `chunk` and `ov` stay valid until
        // the overlapped write completes or is cancelled via `cancel_and_wait`.
        let res = unsafe { WriteFile(pipe, Some(chunk), Some(&mut written_now), Some(&mut ov)) };
        let transferred = match res {
            Ok(()) => {
                if written_now > 0 {
                    written_now
                } else {
                    let mut done = 0u32;
                    // SAFETY: Completion signaled synchronously; retrieve exact byte count.
                    unsafe { GetOverlappedResult(pipe, &ov, &mut done, false) }
                        .map_err(|e| IpcError::Io(format!("GetOverlappedResult(write) gagal: {e}")))?;
                    done
                }
            }
            Err(err) => {
                let code = (err.code().0 as u32) & 0xFFFF;
                if code == ERROR_IO_PENDING.0 {
                    let handles = [io_event.raw(), shutdown_event];
                    // SAFETY: Waiting on valid event handles until write finishes, shutdown, or timeout.
                    let wait = unsafe { WaitForMultipleObjects(&handles, false, PIPE_IO_TIMEOUT_MS) };
                    if wait == WAIT_OBJECT_0 {
                        let mut done = 0u32;
                        // SAFETY: `io_event` signaled completion of `ov`.
                        unsafe { GetOverlappedResult(pipe, &ov, &mut done, false) }.map_err(|e| {
                            IpcError::Io(format!("tulis pipe gagal setelah pending: {e}"))
                        })?;
                        done
                    } else {
                        cancel_and_wait(pipe, &mut ov);
                        if shutdown_flag.load(Ordering::SeqCst) {
                            return Err(IpcError::ConnectionFailed("server sedang ditutup".to_string()));
                        }
                        return Err(IpcError::Io("batas waktu tulis pipe habis".to_string()));
                    }
                } else {
                    return Err(IpcError::Io(format!("WriteFile gagal: {err}")));
                }
            }
        };

        if transferred == 0 {
            return Err(IpcError::Io("WriteFile menulis 0 byte".to_string()));
        }
        offset += transferred as usize;
    }

    Ok(())
}

fn read_exact_sync(pipe: HANDLE, dst: &mut [u8]) -> Result<(), IpcError> {
    let mut offset = 0usize;
    while offset < dst.len() {
        let mut read_now = 0u32;
        // SAFETY: `pipe` is a synchronous client handle and `dst[offset..]` is valid.
        unsafe { ReadFile(pipe, Some(&mut dst[offset..]), Some(&mut read_now), None) }
            .map_err(|e| IpcError::Io(format!("gagal membaca respons pipe: {e}")))?;
        if read_now == 0 {
            return Err(IpcError::Io("EOF tak terduga pada respons pipe".to_string()));
        }
        offset += read_now as usize;
    }
    Ok(())
}

fn write_all_sync(pipe: HANDLE, src: &[u8]) -> Result<(), IpcError> {
    let mut offset = 0usize;
    while offset < src.len() {
        let mut written_now = 0u32;
        // SAFETY: `pipe` is a synchronous client handle and `src[offset..]` is valid.
        unsafe { WriteFile(pipe, Some(&src[offset..]), Some(&mut written_now), None) }
            .map_err(|e| IpcError::Io(format!("gagal mengirim permintaan pipe: {e}")))?;
        if written_now == 0 {
            return Err(IpcError::Io("gagal menulis ke pipe (0 byte)".to_string()));
        }
        offset += written_now as usize;
    }
    Ok(())
}

struct SendPipeHandle(OwnedHandle);

// SAFETY: A Win32 Named Pipe server handle is exclusively owned by one thread at a time and may be
// moved from the creating thread to the accept worker thread.
unsafe impl Send for SendPipeHandle {}

impl SendPipeHandle {
    fn raw(&self) -> HANDLE {
        self.0.0
    }
}

fn create_pipe_instance(
    pipe_wide: &[u16],
    sd: &PipeSecurityDescriptor,
    first_instance: bool,
) -> Result<SendPipeHandle, IpcError> {
    let sa = sd.as_attributes();
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: Creating a local duplex byte-mode overlapped named pipe with restricted DACL and
    // `PIPE_REJECT_REMOTE_CLIENTS` enabled. `FILE_FLAG_FIRST_PIPE_INSTANCE` blocks local squatting.
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_wide.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            PIPE_DEFAULT_TIMEOUT_MS,
            Some(&sa),
        )
    };
    if handle.is_invalid() || handle.0.is_null() {
        let err = std::io::Error::last_os_error();
        return Err(IpcError::Io(format!("CreateNamedPipeW gagal: {err}")));
    }
    Ok(SendPipeHandle(OwnedHandle(handle)))
}

struct WorkerSlotGuard(Arc<AtomicUsize>);

impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve_single_client<F>(
    pipe: HANDLE,
    handler: &F,
    shutdown_flag: &AtomicBool,
    shutdown_event: HANDLE,
) where
    F: Fn(IpcRequest) -> IpcResponse,
{
    let mut len_buf = [0u8; 4];
    if read_exact_overlapped(pipe, &mut len_buf, shutdown_flag, shutdown_event).is_err() {
        return;
    }
    let frame_len = u32::from_le_bytes(len_buf) as usize;
    if validate_frame_len(frame_len).is_err() {
        return;
    }

    let mut payload = vec![0u8; frame_len];
    if read_exact_overlapped(pipe, &mut payload, shutdown_flag, shutdown_event).is_err() {
        return;
    }

    let response = match serde_json::from_slice::<IpcRequest>(&payload) {
        Ok(req) => {
            if matches!(req, IpcRequest::ShutdownDaemon) {
                // Keep `shutdown_event` nonsignaled until the final `Ack` reply is flushed below.
                shutdown_flag.store(true, Ordering::SeqCst);
            }
            handler(req)
        }
        Err(err) => IpcResponse::Error(format!("format permintaan IPC tidak valid: {err}")),
    };

    if let Ok(encoded) = encode_frame(&response) {
        // Use a dedicated dummy event when sending shutdown ack so setting `shutdown_flag` does
        // not abort sending the final reply back to the caller.
        let never_signaled = SharedEventHandle::create_manual_reset();
        let wait_abort_handle = never_signaled
            .as_ref()
            .map(SharedEventHandle::raw)
            .unwrap_or(shutdown_event);
        let dummy_flag = AtomicBool::new(false);
        let _ = write_all_overlapped(pipe, &encoded, &dummy_flag, wait_abort_handle);
        // SAFETY: Flushes pipe buffer so client reads the complete response before disconnect.
        unsafe {
            let _ = FlushFileBuffers(pipe);
        }
    }

    if shutdown_flag.load(Ordering::SeqCst) {
        // SAFETY: Wakes any waiting accept call on daemon shutdown.
        unsafe {
            let _ = SetEvent(shutdown_event);
        }
    }
}

/// Handle controlling a running Named Pipe IPC server thread.
pub struct PipeServerHandle {
    shutdown: Arc<AtomicBool>,
    shutdown_event: Arc<SharedEventHandle>,
    join_handle: Option<JoinHandle<()>>,
}

impl PipeServerHandle {
    /// Signals the IPC server to stop accepting new clients and waits for exit.
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.shutdown_event.signal();
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }

    /// Returns whether the shutdown flag has been triggered (e.g. by `ShutdownDaemon`).
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }
}

impl Drop for PipeServerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.shutdown_event.signal();
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Starts a local Windows Named Pipe server restricted to SYSTEM, Administrators, and the current user.
pub fn start_pipe_server<F>(
    pipe_name: &str,
    shutdown_flag: Arc<AtomicBool>,
    handler: F,
) -> Result<PipeServerHandle, IpcError>
where
    F: Fn(IpcRequest) -> IpcResponse + Send + Sync + 'static,
{
    validate_pipe_name(pipe_name)?;
    let pipe_wide = to_wide_null(pipe_name);
    let sd = build_restricted_pipe_sd()?;
    let shutdown_event = Arc::new(SharedEventHandle::create_manual_reset()?);

    // Create the first pipe instance synchronously with FILE_FLAG_FIRST_PIPE_INSTANCE so
    // immediate client connects succeed and pre-squatted pipe names fail cleanly.
    let mut initial_pipe = Some(create_pipe_instance(&pipe_wide, &sd, true)?);
    let thread_shutdown = Arc::clone(&shutdown_flag);
    let thread_event = Arc::clone(&shutdown_event);
    let handler = Arc::new(handler);

    let join_handle = thread::Builder::new()
        .name("dping-ipc-server".to_string())
        .spawn(move || {
            let connect_event = match SharedEventHandle::create_manual_reset() {
                Ok(ev) => ev,
                Err(_) => return,
            };
            let active_workers = Arc::new(AtomicUsize::new(0));
            let mut workers: Vec<JoinHandle<()>> = Vec::new();

            while !thread_shutdown.load(Ordering::SeqCst) {
                workers.retain(|h| !h.is_finished());

                let pipe = match initial_pipe
                    .take()
                    .ok_or(())
                    .or_else(|_| create_pipe_instance(&pipe_wide, &sd, false))
                {
                    Ok(p) => p,
                    Err(_) => {
                        let _ = unsafe {
                            WaitForSingleObject(thread_event.raw(), PIPE_ACCEPT_POLL_MS)
                        };
                        continue;
                    }
                };

                // SAFETY: Ensure manual-reset event starts nonsignaled before each accept.
                unsafe {
                    let _ = ResetEvent(connect_event.raw());
                }
                let mut ov = OVERLAPPED {
                    hEvent: connect_event.raw(),
                    ..OVERLAPPED::default()
                };

                // SAFETY: `pipe` is an overlapped server instance and `ov` lives until completed or cancelled.
                let connected = match unsafe { ConnectNamedPipe(pipe.raw(), Some(&mut ov)) } {
                    Ok(()) => true,
                    Err(err) => {
                        let code = (err.code().0 as u32) & 0xFFFF;
                        if code == ERROR_PIPE_CONNECTED.0 {
                            true
                        } else if code == ERROR_IO_PENDING.0 {
                            let mut got_client = false;
                            loop {
                                if thread_shutdown.load(Ordering::SeqCst) {
                                    cancel_and_wait(pipe.raw(), &mut ov);
                                    break;
                                }
                                let handles = [connect_event.raw(), thread_event.raw()];
                                // SAFETY: Valid event handles owned by this thread / Arc.
                                let wait = unsafe {
                                    WaitForMultipleObjects(&handles, false, PIPE_ACCEPT_POLL_MS)
                                };
                                if wait == WAIT_OBJECT_0 {
                                    let mut dummy = 0u32;
                                    // SAFETY: `connect_event` signaled completion of `ov`.
                                    got_client = unsafe {
                                        GetOverlappedResult(pipe.raw(), &ov, &mut dummy, false)
                                    }
                                    .is_ok();
                                    break;
                                } else if wait == WAIT_TIMEOUT {
                                    continue;
                                } else {
                                    cancel_and_wait(pipe.raw(), &mut ov);
                                    break;
                                }
                            }
                            got_client
                        } else {
                            false
                        }
                    }
                };

                if connected {
                    // Pre-create the next listening instance BEFORE serving/spawning so clients
                    // never encounter a zero-instance pipe gap during slow WinHTTP handlers.
                    if initial_pipe.is_none() && !thread_shutdown.load(Ordering::SeqCst) {
                        if let Ok(next_inst) = create_pipe_instance(&pipe_wide, &sd, false) {
                            initial_pipe = Some(next_inst);
                        }
                    }

                    let prev = active_workers.fetch_add(1, Ordering::SeqCst);
                    if prev < MAX_IPC_WORKERS {
                        let slot_guard = WorkerSlotGuard(Arc::clone(&active_workers));
                        let worker_handler = Arc::clone(&handler);
                        let worker_shutdown = Arc::clone(&thread_shutdown);
                        let worker_event = Arc::clone(&thread_event);
                        match thread::Builder::new()
                            .name("dping-ipc-worker".to_string())
                            .spawn(move || {
                                let _slot = slot_guard;
                                serve_single_client(
                                    pipe.raw(),
                                    worker_handler.as_ref(),
                                    &worker_shutdown,
                                    worker_event.raw(),
                                );
                                // SAFETY: Releases client end cleanly before dropping pipe handle.
                                unsafe {
                                    let _ = DisconnectNamedPipe(pipe.raw());
                                }
                                drop(pipe);
                            }) {
                            Ok(handle) => {
                                workers.push(handle);
                            }
                            Err(_) => {
                                // Drop slot guard so active_workers stays accurate.
                                active_workers.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                    } else {
                        active_workers.fetch_sub(1, Ordering::SeqCst);
                        // Pool saturated: reply immediately with error rather than blocking forever.
                        let busy = IpcResponse::Error(
                            "Layanan DPing sedang memproses banyak permintaan; coba sesaat lagi."
                                .to_string(),
                        );
                        if let Ok(encoded) = encode_frame(&busy) {
                            let dummy_flag = AtomicBool::new(false);
                            let _ = write_all_overlapped(
                                pipe.raw(),
                                &encoded,
                                &dummy_flag,
                                thread_event.raw(),
                            );
                            unsafe {
                                let _ = FlushFileBuffers(pipe.raw());
                                let _ = DisconnectNamedPipe(pipe.raw());
                            }
                        }
                        drop(pipe);
                    }
                } else {
                    drop(pipe);
                }
            }

            // Close any unused pre-created listening instance before joining workers.
            drop(initial_pipe);
            for handle in workers {
                let _ = handle.join();
            }
        })
        .map_err(|e| IpcError::Io(format!("gagal membuat thread server IPC: {e}")))?;

    Ok(PipeServerHandle {
        shutdown: shutdown_flag,
        shutdown_event,
        join_handle: Some(join_handle),
    })
}

/// Sends a single typed request to the DPing Named Pipe daemon and reads its response.
pub fn send_pipe_request(pipe_name: &str, req: &IpcRequest) -> Result<IpcResponse, IpcError> {
    validate_pipe_name(pipe_name)?;
    let encoded = encode_frame(req)?;
    let pipe_wide = to_wide_null(pipe_name);

    let mut pipe_handle = None;
    for attempt in 0..=PIPE_CLIENT_MAX_RETRIES {
        // SAFETY: Opens existing local Named Pipe with read/write access and no inheritance.
        match unsafe {
            CreateFileW(
                PCWSTR(pipe_wide.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        } {
            Ok(h) => {
                pipe_handle = Some(OwnedHandle(h));
                break;
            }
            Err(err) => {
                let code = (err.code().0 as u32) & 0xFFFF;
                if code == ERROR_PIPE_BUSY.0 && attempt < PIPE_CLIENT_MAX_RETRIES {
                    // SAFETY: Waits until an instance of `pipe_wide` becomes available.
                    let _ = unsafe {
                        WaitNamedPipeW(PCWSTR(pipe_wide.as_ptr()), PIPE_CLIENT_RETRY_WAIT_MS)
                    };
                    continue;
                }
                if attempt < PIPE_CLIENT_MAX_RETRIES && code == ERROR_FILE_NOT_FOUND.0 {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                return Err(IpcError::ConnectionFailed(format!("{err}")));
            }
        }
    }

    let pipe = pipe_handle
        .ok_or_else(|| IpcError::ConnectionFailed("semua percobaan koneksi pipe gagal".to_string()))?;

    write_all_sync(pipe.0, &encoded)?;
    // SAFETY: Ensures complete request frame reaches the daemon before reading reply.
    unsafe {
        let _ = FlushFileBuffers(pipe.0);
    }

    let mut len_buf = [0u8; 4];
    read_exact_sync(pipe.0, &mut len_buf)?;
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    validate_frame_len(resp_len)?;

    let mut resp_payload = vec![0u8; resp_len];
    read_exact_sync(pipe.0, &mut resp_payload)?;
    serde_json::from_slice::<IpcResponse>(&resp_payload)
        .map_err(|e| IpcError::Serialization(format!("gagal decode respons JSON: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{EngineMode, TrayIndicator};

    fn sample_status() -> EngineStatusSnapshot {
        EngineStatusSnapshot {
            mode: EngineMode::FullAdmin,
            tray: TrayIndicator::GuardingGreen,
            active_game: Some("Valorant".to_string()),
            current_ping_ms: Some(23.5),
            current_jitter_ms: 1.2,
            current_loss_pct: 0.0,
            rollback_clean: true,
            wifi_scan_paused: false,
            focus_mode_active: false,
            status_headline: "DPing — Game aktif & koneksi stabil".to_string(),
            recommended_actions: Vec::new(),
            vpn_disabled_names: Vec::new(),
            active_dns_override: Vec::new(),
            active_dns_interface: None,
            top_bandwidth_apps: Vec::new(),
            latest_report: None,
        }
    }

    #[test]
    fn test_named_pipe_roundtrip_status_and_shutdown() {
        let pipe_name = format!(r"\\.\pipe\DPingTest_{}", std::process::id());
        let shutdown = Arc::new(AtomicBool::new(false));
        let expected = sample_status();
        let expected_clone = expected.clone();

        let server = start_pipe_server(&pipe_name, Arc::clone(&shutdown), move |req| match req {
            IpcRequest::GetStatus => IpcResponse::Status(expected_clone.clone()),
            IpcRequest::ShutdownDaemon => IpcResponse::Ack,
            _ => IpcResponse::Error("unexpected".to_string()),
        })
        .expect("pipe server should start");

        let resp = send_pipe_request(&pipe_name, &IpcRequest::GetStatus)
            .expect("GetStatus should succeed");
        assert_eq!(resp, IpcResponse::Status(expected));

        let ack = send_pipe_request(&pipe_name, &IpcRequest::ShutdownDaemon)
            .expect("ShutdownDaemon should succeed");
        assert_eq!(ack, IpcResponse::Ack);
        assert!(shutdown.load(std::sync::atomic::Ordering::SeqCst));

        server.stop();
    }

    #[test]
    fn test_ipc_rejects_oversized_frame_and_invalid_pipe_name() {
        let err = send_pipe_request("invalid_name", &IpcRequest::GetStatus).unwrap_err();
        assert!(matches!(err, IpcError::InvalidPipeName(_)));

        let oversized_note = "a".repeat(MAX_IPC_FRAME_BYTES + 16);
        let req = IpcRequest::RequestAiConsult {
            prompt_note: Some(oversized_note),
        };
        let err = send_pipe_request(r"\\.\pipe\DPingTestUnused", &req).unwrap_err();
        assert!(matches!(err, IpcError::FrameTooLarge(_)));
    }

    #[test]
    fn test_ipc_concurrent_status_not_blocked_by_slow_request_and_first_instance_blocks_squat() {
        let pipe_name = format!(r"\\.\pipe\DPingTestConc_{}", std::process::id());
        let shutdown = Arc::new(AtomicBool::new(false));
        let expected = sample_status();
        let expected_clone = expected.clone();

        let server = start_pipe_server(&pipe_name, Arc::clone(&shutdown), move |req| match req {
            IpcRequest::RequestAiConsult { .. } => {
                thread::sleep(Duration::from_millis(500));
                IpcResponse::AiReply("ok".to_string())
            }
            IpcRequest::GetStatus => IpcResponse::Status(expected_clone.clone()),
            _ => IpcResponse::Ack,
        })
        .expect("first pipe server should start");

        // Second server on same pipe name must fail (FILE_FLAG_FIRST_PIPE_INSTANCE).
        let squat_res = start_pipe_server(
            &pipe_name,
            Arc::new(AtomicBool::new(false)),
            |_| IpcResponse::Ack,
        );
        assert!(
            squat_res.is_err(),
            "second server must be rejected by FILE_FLAG_FIRST_PIPE_INSTANCE"
        );

        let slow_pipe = pipe_name.clone();
        let slow_handle = thread::spawn(move || {
            send_pipe_request(
                &slow_pipe,
                &IpcRequest::RequestAiConsult { prompt_note: None },
            )
            .expect("slow request should still succeed")
        });

        thread::sleep(Duration::from_millis(80));
        let started = std::time::Instant::now();
        let resp = send_pipe_request(&pipe_name, &IpcRequest::GetStatus)
            .expect("GetStatus must succeed while slow request is running");
        let elapsed = started.elapsed();
        assert_eq!(resp, IpcResponse::Status(expected));
        assert!(
            elapsed < Duration::from_millis(250),
            "GetStatus was blocked by slow request ({elapsed:?})"
        );

        assert_eq!(slow_handle.join().unwrap(), IpcResponse::AiReply("ok".to_string()));
        server.stop();
    }
}
