use std::ffi::c_void;
use std::io;
use std::mem::size_of;

use windows::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SystemProcessInformation,
};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, FILETIME, HANDLE, NTSTATUS};
use windows::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SUSPEND_RESUME,
    QueryFullProcessImageNameW, SetPriorityClass,
};
use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

use super::{
    LiveProcessInfo, OwnedHandle, ProcessEnumerator, SuspendedProcessRecord, WinMutateError,
    exe_basename,
};

const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = NTSTATUS(0xC000_0004_u32 as i32);
const PROCESS_IO_PRIORITY_CLASS: i32 = 33;
const IO_PRIORITY_HINT_VERY_LOW: u32 = 0;

/// Critical Windows system, DPing self, and anti-cheat process names that must never
/// be throttled or suspended.
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "wininit.exe",
    "smss.exe",
    "dwm.exe",
    "system",
    "registry",
    "dping.exe",
    "vgc.exe",
    "vgk",
    "vgk.sys",
    "riotclientservices.exe",
    "riot client.exe",
    "riotclientux.exe",
    "riotclientcrashhandler.exe",
    "valorant.exe",
];

#[derive(Debug, Default, Clone, Copy)]
pub struct WinProcessEnumerator;

/// Returns `true` when `pid` or `name` refers to a critical OS, self, or anti-cheat process.
pub(crate) fn is_protected_process(pid: u32, name: &str) -> bool {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return true;
    }
    let base = exe_basename(name);
    PROTECTED_PROCESS_NAMES
        .iter()
        .any(|protected| base.eq_ignore_ascii_case(protected))
}

fn ensure_mutable_process(pid: u32, provided_name: Option<&str>) -> Result<(), WinMutateError> {
    if let Some(name) = provided_name {
        if is_protected_process(pid, name) {
            return Err(WinMutateError::ProtectedProcess(format!(
                "refused to mutate protected process '{name}' (pid {pid})"
            )));
        }
    } else if pid == 0 || pid == 4 || pid == std::process::id() {
        return Err(WinMutateError::ProtectedProcess(format!(
            "refused to mutate protected PID {pid}"
        )));
    }

    // Verify live process table passively so protected processes cannot be bypassed by alias.
    if let Ok(procs) = WinProcessEnumerator.list_processes() {
        if let Some(live) = procs.iter().find(|p| p.pid == pid) {
            if is_protected_process(pid, &live.name) {
                return Err(WinMutateError::ProtectedProcess(format!(
                    "refused to mutate protected process '{}' (pid {pid})",
                    live.name
                )));
            }
        }
    }
    Ok(())
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn map_win32_err(err: windows::core::Error, context: &str) -> WinMutateError {
    let code = (err.code().0 as u32) & 0xFFFF;
    if code == ERROR_ACCESS_DENIED.0 {
        WinMutateError::AccessDenied(format!("{context}: {err}"))
    } else {
        WinMutateError::Win32Error {
            code,
            context: format!("{context}: {err}"),
        }
    }
}

fn query_process_creation_and_name(handle: HANDLE) -> Result<(u64, Option<String>), WinMutateError> {
    let mut create = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` is an open process handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
    unsafe {
        GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user)
            .map_err(|e| map_win32_err(e, "GetProcessTimes"))?;
    }

    let mut buf = vec![0u16; 512];
    let mut len = buf.len() as u32;
    // SAFETY: `handle` is valid and `buf` is a writable UTF-16 buffer of `len` elements.
    let name_opt = unsafe {
        if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
        {
            let slice = &buf[..(len as usize).min(buf.len())];
            Some(String::from_utf16_lossy(slice))
        } else {
            None
        }
    };

    Ok((filetime_to_u64(create), name_opt))
}

unsafe fn nt_set_information_process(
    handle: HANDLE,
    info_class: i32,
    info: *const c_void,
    info_len: u32,
) -> NTSTATUS {
    windows::core::link!("ntdll.dll" "system" fn NtSetInformationProcess(
        process_handle: HANDLE,
        process_information_class: i32,
        process_information: *const c_void,
        process_information_length: u32
    ) -> NTSTATUS);
    unsafe { NtSetInformationProcess(handle, info_class, info, info_len) }
}

unsafe fn nt_suspend_process(handle: HANDLE) -> NTSTATUS {
    windows::core::link!("ntdll.dll" "system" fn NtSuspendProcess(process_handle: HANDLE) -> NTSTATUS);
    unsafe { NtSuspendProcess(handle) }
}

unsafe fn nt_resume_process(handle: HANDLE) -> NTSTATUS {
    windows::core::link!("ntdll.dll" "system" fn NtResumeProcess(process_handle: HANDLE) -> NTSTATUS);
    unsafe { NtResumeProcess(handle) }
}

pub(crate) fn lower_process_priority_impl(pid: u32) -> Result<(), WinMutateError> {
    ensure_mutable_process(pid, None)?;

    // SAFETY: Only called on non-protected PIDs after runtime guard check.
    let handle = unsafe {
        OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }
    .map_err(|e| map_win32_err(e, "OpenProcess(PROCESS_SET_INFORMATION)"))?;
    let guard = OwnedHandle(handle);

    if let Ok((_, Some(full_path))) = query_process_creation_and_name(guard.0) {
        if is_protected_process(pid, &full_path) {
            return Err(WinMutateError::ProtectedProcess(format!(
                "refused to lower priority of protected process '{}'",
                exe_basename(&full_path)
            )));
        }
    }

    // SAFETY: `guard.0` is an open handle with `PROCESS_SET_INFORMATION`.
    unsafe {
        SetPriorityClass(guard.0, BELOW_NORMAL_PRIORITY_CLASS)
            .map_err(|e| map_win32_err(e, "SetPriorityClass"))?;
    }

    let io_hint = IO_PRIORITY_HINT_VERY_LOW;
    // SAFETY: `guard.0` is valid and `io_hint` is a 4-byte `IO_PRIORITY_HINT`.
    let status = unsafe {
        nt_set_information_process(
            guard.0,
            PROCESS_IO_PRIORITY_CLASS,
            (&raw const io_hint).cast(),
            size_of::<u32>() as u32,
        )
    };
    if status.0 < 0 {
        return Err(WinMutateError::Win32Error {
            code: status.0 as u32,
            context: "NtSetInformationProcess(ProcessIoPriority)".to_string(),
        });
    }
    Ok(())
}

pub(crate) fn suspend_process_impl(
    pid: u32,
    creation_time_100ns: u64,
    name: &str,
) -> Result<SuspendedProcessRecord, WinMutateError> {
    ensure_mutable_process(pid, Some(name))?;

    // SAFETY: Only called on non-protected PIDs after runtime guard check.
    let handle = unsafe {
        OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }
    .map_err(|e| map_win32_err(e, "OpenProcess(PROCESS_SUSPEND_RESUME)"))?;
    let guard = OwnedHandle(handle);

    let (actual_create_time, full_path_opt) = query_process_creation_and_name(guard.0)?;
    if creation_time_100ns != 0 && actual_create_time != creation_time_100ns {
        return Err(WinMutateError::PidMismatch(format!(
            "PID {pid} creation time mismatch: expected {creation_time_100ns}, live {actual_create_time}"
        )));
    }
    if let Some(full_path) = &full_path_opt {
        if is_protected_process(pid, full_path) {
            return Err(WinMutateError::ProtectedProcess(format!(
                "refused to suspend protected process '{}'",
                exe_basename(full_path)
            )));
        }
        if !exe_basename(full_path).eq_ignore_ascii_case(exe_basename(name)) {
            return Err(WinMutateError::PidMismatch(format!(
                "PID {pid} image mismatch: expected '{name}', live '{}'",
                exe_basename(full_path)
            )));
        }
    }

    // SAFETY: `guard.0` is an open handle with `PROCESS_SUSPEND_RESUME`.
    let status = unsafe { nt_suspend_process(guard.0) };
    if status.0 < 0 {
        return Err(WinMutateError::Win32Error {
            code: status.0 as u32,
            context: "NtSuspendProcess".to_string(),
        });
    }

    Ok(SuspendedProcessRecord {
        pid,
        creation_time_100ns: actual_create_time,
        image_name: exe_basename(name).to_string(),
    })
}

pub(crate) fn resume_process_impl(rec: &SuspendedProcessRecord) -> Result<(), WinMutateError> {
    ensure_mutable_process(rec.pid, Some(&rec.image_name))?;

    // SAFETY: Only called on non-protected PIDs after runtime guard check.
    let handle = unsafe {
        OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            rec.pid,
        )
    }
    .map_err(|e| map_win32_err(e, "OpenProcess(PROCESS_SUSPEND_RESUME)"))?;
    let guard = OwnedHandle(handle);

    let (actual_create_time, full_path_opt) = query_process_creation_and_name(guard.0)?;
    if actual_create_time != rec.creation_time_100ns {
        return Err(WinMutateError::PidMismatch(format!(
            "refused to resume recycled PID {}: expected {}, live {actual_create_time}",
            rec.pid, rec.creation_time_100ns
        )));
    }
    if let Some(full_path) = &full_path_opt {
        if !exe_basename(full_path).eq_ignore_ascii_case(exe_basename(&rec.image_name)) {
            return Err(WinMutateError::PidMismatch(format!(
                "refused to resume recycled PID {}: expected '{}', live '{}'",
                rec.pid,
                rec.image_name,
                exe_basename(full_path)
            )));
        }
    }

    // SAFETY: `guard.0` is an open handle with `PROCESS_SUSPEND_RESUME` and verified identity.
    let status = unsafe { nt_resume_process(guard.0) };
    if status.0 < 0 {
        return Err(WinMutateError::Win32Error {
            code: status.0 as u32,
            context: "NtResumeProcess".to_string(),
        });
    }
    Ok(())
}

impl ProcessEnumerator for WinProcessEnumerator {
    /// Passively lists running processes using `NtQuerySystemInformation(SystemProcessInformation)`
    /// without opening any process handles.
    fn list_processes(&self) -> io::Result<Vec<LiveProcessInfo>> {
        let mut buf_size: usize = 256 * 1024;
        const MAX_BUF_SIZE: usize = 64 * 1024 * 1024;
        let mut buf: Vec<u8> = Vec::new();
        let mut returned_len: u32 = 0;

        loop {
            buf.resize(buf_size, 0);
            // SAFETY: `buf` is uniquely owned and `buf.len()` bytes writable.
            let status = unsafe {
                NtQuerySystemInformation(
                    SystemProcessInformation,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut returned_len,
                )
            };

            if status == STATUS_INFO_LENGTH_MISMATCH {
                let next_size = (returned_len as usize)
                    .saturating_add(64 * 1024)
                    .max(buf_size.saturating_mul(2));
                if next_size > MAX_BUF_SIZE {
                    return Err(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "SystemProcessInformation exceeded maximum buffer limit",
                    ));
                }
                buf_size = next_size;
                continue;
            }
            if status.0 < 0 {
                return Err(io::Error::other(format!(
                    "NtQuerySystemInformation(SystemProcessInformation) failed: NTSTATUS(0x{:08x})",
                    status.0 as u32
                )));
            }
            break;
        }

        let valid_len = if returned_len > 0 && (returned_len as usize) <= buf.len() {
            returned_len as usize
        } else {
            buf.len()
        };

        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start + valid_len;
        let mut offset = 0usize;
        let mut processes = Vec::with_capacity(128);

        while offset.saturating_add(size_of::<SYSTEM_PROCESS_INFORMATION>()) <= valid_len {
            // SAFETY: Bounds verified above; `SYSTEM_PROCESS_INFORMATION` starts at `offset`.
            let entry_ptr = unsafe { buf.as_ptr().add(offset) }.cast::<SYSTEM_PROCESS_INFORMATION>();
            // SAFETY: `read_unaligned` avoids alignment UB if `NextEntryOffset` isn't 8-byte aligned.
            let entry = unsafe { entry_ptr.read_unaligned() };

            let pid = entry.UniqueProcessId.0 as usize as u32;
            // Windows `SYSTEM_PROCESS_INFORMATION` stores `CreateTime` (LARGE_INTEGER 100ns)
            // at byte offset 32 (Reserved1[24..32]).
            let raw_create_time = i64::from_le_bytes([
                entry.Reserved1[24],
                entry.Reserved1[25],
                entry.Reserved1[26],
                entry.Reserved1[27],
                entry.Reserved1[28],
                entry.Reserved1[29],
                entry.Reserved1[30],
                entry.Reserved1[31],
            ]);
            let creation_time_100ns = if raw_create_time > 0 {
                raw_create_time as u64
            } else {
                0
            };

            let name = if pid == 0 {
                "System Idle Process".to_string()
            } else {
                decode_image_name_safe(
                    entry.ImageName.Buffer.0,
                    entry.ImageName.Length as usize,
                    buf_start,
                    buf_end,
                )
            };

            processes.push(LiveProcessInfo {
                pid,
                creation_time_100ns,
                name,
                exe_path: None,
            });

            if entry.NextEntryOffset == 0 {
                break;
            }
            let next_offset = offset.saturating_add(entry.NextEntryOffset as usize);
            if next_offset <= offset {
                break;
            }
            offset = next_offset;
        }

        Ok(processes)
    }
}

fn decode_image_name_safe(
    ptr: *const u16,
    byte_len: usize,
    buf_start: usize,
    buf_end: usize,
) -> String {
    if ptr.is_null() || byte_len < 2 {
        return String::new();
    }
    let ptr_addr = ptr as usize;
    if ptr_addr < buf_start || ptr_addr.saturating_add(byte_len) > buf_end {
        return String::new();
    }
    let units = byte_len / 2;
    let mut utf16 = Vec::with_capacity(units);
    for idx in 0..units {
        // SAFETY: Verified `[ptr_addr, ptr_addr + byte_len)` lies inside the live buffer;
        // `read_unaligned` avoids UB even if `ImageName.Buffer` is not 2-byte aligned.
        let unit = unsafe { std::ptr::read_unaligned(ptr.cast::<u8>().add(idx * 2).cast::<u16>()) };
        utf16.push(unit);
    }
    String::from_utf16_lossy(&utf16)
}

/// Running desktop window candidate surfaced by the Discord-style auto-detect game picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedGuiApp {
    pub display_name: String,
    pub exe_name: String,
    pub pid: u32,
}

const IGNORED_PICKER_EXES: &[&str] = &[
    "dping.exe",
    "explorer.exe",
    "textinputhost.exe",
    "applicationframehost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "systemsettings.exe",
    "lockapp.exe",
    "taskmgr.exe",
    "nvidia overlay.exe",
    "nahimicsvc64.exe",
    "widgets.exe",
];

/// Deduplicates, filters OS/self entries, and sorts auto-detected desktop windows cleanly.
pub fn filter_detected_app_candidates(
    raw: Vec<DetectedGuiApp>,
    self_pid: u32,
) -> Vec<DetectedGuiApp> {
    let mut seen_exes = std::collections::HashSet::new();
    let mut out = Vec::new();
    for mut app in raw {
        let exe = exe_basename(&app.exe_name).trim().to_string();
        let title = app.display_name.trim().to_string();
        if app.pid == 0 || app.pid == self_pid || exe.is_empty() || title.is_empty() {
            continue;
        }
        let exe_low = exe.to_ascii_lowercase();
        if IGNORED_PICKER_EXES.iter().any(|ignored| *ignored == exe_low) {
            continue;
        }
        if !seen_exes.insert(exe_low) {
            continue;
        }
        app.exe_name = exe;
        // Truncate overly long window titles cleanly for compact dropdown rows.
        app.display_name = if title.chars().count() > 56 {
            let head: String = title.chars().take(53).collect();
            format!("{head}...")
        } else {
            title
        };
        out.push(app);
    }
    out.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
    });
    out
}

/// Passively discovers visible desktop applications/games using `EnumWindows` and
/// `NtQuerySystemInformation` — zero `OpenProcess` handles on game or anti-cheat processes.
pub fn detect_running_gui_apps() -> Vec<DetectedGuiApp> {
    use std::collections::HashMap;
    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GWL_EXSTYLE, GetWindowLongW, GetWindowTextLengthW, GetWindowTextW,
        GetWindowThreadProcessId, IsWindowVisible, WS_EX_TOOLWINDOW,
    };
    use windows::core::BOOL;

    let procs = match WinProcessEnumerator.list_processes() {
        Ok(list) => list,
        Err(_) => return Vec::new(),
    };
    let names_by_pid: HashMap<u32, String> = procs
        .into_iter()
        .map(|p| (p.pid, exe_basename(&p.name).to_string()))
        .collect();

    struct EnumCtx<'a> {
        names_by_pid: &'a HashMap<u32, String>,
        out: Vec<DetectedGuiApp>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` points to the stack-allocated `EnumCtx` for the duration of `EnumWindows`.
        let ctx = unsafe { &mut *(lparam.0 as *mut EnumCtx<'_>) };
        if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
            return BOOL(1);
        }
        let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
        if (ex_style & WS_EX_TOOLWINDOW.0) != 0 {
            return BOOL(1);
        }
        let title_len = unsafe { GetWindowTextLengthW(hwnd) };
        if title_len <= 0 {
            return BOOL(1);
        }
        let mut buf = vec![0u16; (title_len as usize).saturating_add(1)];
        let copied = unsafe { GetWindowTextW(hwnd, &mut buf) };
        if copied <= 0 {
            return BOOL(1);
        }
        let title = String::from_utf16_lossy(&buf[..copied as usize]);
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }
        if let Some(exe_name) = ctx.names_by_pid.get(&pid) {
            ctx.out.push(DetectedGuiApp {
                display_name: title,
                exe_name: exe_name.clone(),
                pid,
            });
        }
        BOOL(1)
    }

    let mut ctx = EnumCtx {
        names_by_pid: &names_by_pid,
        out: Vec::new(),
    };
    let _ = unsafe { EnumWindows(Some(enum_cb), LPARAM((&mut ctx as *mut EnumCtx<'_>) as isize)) };
    filter_detected_app_candidates(ctx.out, std::process::id())
}

/// Opens a native Windows File Explorer dialog to pick an executable (`*.exe`) and returns its basename.
pub fn pick_exe_file_dialog() -> Option<String> {
    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows::core::{PCWSTR, PWSTR};

    // Double-null-terminated Win32 filter string.
    let filter: Vec<u16> = "Aplikasi (*.exe)\0*.exe\0Semua File (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Pilih Aplikasi (.exe)\0".encode_utf16().collect();
    let mut file_buf = vec![0u16; 1024];
    let mut ofn = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };

    // SAFETY: `ofn`, `filter`, `title`, and `file_buf` stay valid throughout the modal call.
    if unsafe { GetOpenFileNameW(&mut ofn) }.as_bool() {
        let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        let full = String::from_utf16_lossy(&file_buf[..len]);
        let name = exe_basename(&full).trim().to_string();
        if !name.is_empty() {
            return Some(name);
        }
    }
    None
}

/// Opens a native Windows Save File dialog for exporting DPing session logs as `.json`.
pub fn pick_save_json_dialog(default_name: &str) -> Option<std::path::PathBuf> {
    use windows::Win32::UI::Controls::Dialogs::{
        GetSaveFileNameW, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let filter: Vec<u16> = "File JSON (*.json)\0*.json\0Semua File (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Simpan Export Log DPing (JSON)\0".encode_utf16().collect();
    let def_ext: Vec<u16> = "json\0".encode_utf16().collect();
    let mut file_buf = vec![0u16; 1024];
    for (dst, src) in file_buf.iter_mut().zip(default_name.encode_utf16()) {
        *dst = src;
    }

    let mut ofn = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        lpstrDefExt: PCWSTR(def_ext.as_ptr()),
        Flags: OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };

    // SAFETY: All pointers in `ofn` remain valid throughout `GetSaveFileNameW`.
    if unsafe { GetSaveFileNameW(&mut ofn) }.as_bool() {
        let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        let full = String::from_utf16_lossy(&file_buf[..len]);
        if !full.trim().is_empty() {
            return Some(std::path::PathBuf::from(full));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_passive_process_enum_finds_current_pid() {
        let enumerator = WinProcessEnumerator;
        let procs = enumerator
            .list_processes()
            .expect("passive process enumeration should succeed");
        let my_pid = std::process::id();
        let current = procs
            .iter()
            .find(|p| p.pid == my_pid)
            .expect("current PID must be present in SystemProcessInformation");
        assert!(
            current.creation_time_100ns > 0,
            "current process creation_time_100ns should be non-zero"
        );
        assert!(
            !current.name.is_empty(),
            "current process image name should not be empty"
        );
        assert!(
            procs.iter().all(|p| p.exe_path.is_none()),
            "passive enumeration must never call OpenProcess on processes"
        );

        // Verify SystemProcessInformation CreateTime offset matches GetProcessTimes for self.
        let self_handle = unsafe { windows::Win32::System::Threading::GetCurrentProcess() };
        let (expected_create_time, _) =
            query_process_creation_and_name(self_handle).expect("GetProcessTimes on self");
        assert_eq!(current.creation_time_100ns, expected_create_time);
    }

    #[test]
    fn test_runtime_guard_refuses_critical_and_anticheat_processes() {
        let mutator_err_vgc = suspend_process_impl(999_999, 1, "vgc.exe").unwrap_err();
        assert!(matches!(mutator_err_vgc, WinMutateError::ProtectedProcess(_)));

        let mutator_err_lsass = suspend_process_impl(999_999, 1, "lsass.exe").unwrap_err();
        assert!(matches!(mutator_err_lsass, WinMutateError::ProtectedProcess(_)));

        let mutator_err_self =
            lower_process_priority_impl(std::process::id()).unwrap_err();
        assert!(matches!(mutator_err_self, WinMutateError::ProtectedProcess(_)));

        let mutator_err_riot_client = lower_process_priority_impl(999_999);
        let _ = mutator_err_riot_client;
        assert!(
            is_protected_process(999_999, "Riot Client.exe"),
            "Riot Client.exe must be protected at runtime"
        );
        assert!(
            is_protected_process(999_999, "RiotClientUx.exe"),
            "RiotClientUx.exe must be protected at runtime"
        );
        assert!(
            is_protected_process(999_999, "VALORANT.exe"),
            "VALORANT.exe must be protected at runtime"
        );
    }

    #[test]
    fn test_decode_image_name_safe_handles_unaligned_pointer() {
        let mut backing = vec![0xAAu8; 32];
        let encoded: Vec<u16> = "game.exe".encode_utf16().collect();
        let byte_len = encoded.len() * 2;
        for (i, unit) in encoded.iter().enumerate() {
            let bytes = unit.to_ne_bytes();
            backing[1 + i * 2] = bytes[0];
            backing[1 + i * 2 + 1] = bytes[1];
        }
        let unaligned_ptr = unsafe { backing.as_ptr().add(1).cast::<u16>() };
        assert_eq!((unaligned_ptr as usize) % 2, 1);
        let decoded = decode_image_name_safe(
            unaligned_ptr,
            byte_len,
            backing.as_ptr() as usize,
            backing.as_ptr() as usize + backing.len(),
        );
        assert_eq!(decoded, "game.exe");
    }

    #[test]
    fn test_filter_detected_app_candidates_dedupes_and_skips_os_and_self() {
        let raw = vec![
            DetectedGuiApp {
                display_name: "DPing — Pendamping Latensi Game".to_string(),
                exe_name: "dping.exe".to_string(),
                pid: 100,
            },
            DetectedGuiApp {
                display_name: "Self Window".to_string(),
                exe_name: "mytest.exe".to_string(),
                pid: 42,
            },
            DetectedGuiApp {
                display_name: "Program Manager".to_string(),
                exe_name: "explorer.exe".to_string(),
                pid: 200,
            },
            DetectedGuiApp {
                display_name: "VALORANT  ".to_string(),
                exe_name: "VALORANT-Win64-Shipping.exe".to_string(),
                pid: 300,
            },
            DetectedGuiApp {
                display_name: "Duplicate Valorant".to_string(),
                exe_name: "valorant-win64-shipping.exe".to_string(),
                pid: 300,
            },
            DetectedGuiApp {
                display_name: "Blender 4.3".to_string(),
                exe_name: "blender.exe".to_string(),
                pid: 400,
            },
        ];
        let filtered = filter_detected_app_candidates(raw, 42);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].display_name, "Blender 4.3");
        assert_eq!(filtered[1].display_name, "VALORANT");
    }
}
