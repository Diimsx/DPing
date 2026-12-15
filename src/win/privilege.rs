use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE, HLOCAL, LocalFree, RPC_E_CHANGED_MODE};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskService, TASK_ACTION_EXEC, TASK_CREATE_OR_UPDATE,
    TASK_LOGON_INTERACTIVE_TOKEN, TASK_RUNLEVEL_HIGHEST, TASK_TRIGGER_LOGON, TaskScheduler,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, Interface, PCWSTR};

use super::{OwnedHandle, PrivilegeManager, WinMutateError};

const AUTOSTART_TASK_NAME: &str = "DPingAutoStart";
const AUTOSTART_TASK_ARGS: &str = "";

#[derive(Debug, Default, Clone, Copy)]
pub struct WinPrivilegeManager;

struct ComApartmentGuard(bool);

impl ComApartmentGuard {
    fn init() -> Result<Self, WinMutateError> {
        // SAFETY: Initializes COM STA for current thread; RPC_E_CHANGED_MODE means already initialized.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            Ok(Self(false))
        } else if hr.is_ok() {
            Ok(Self(true))
        } else {
            Err(WinMutateError::ComError(format!(
                "CoInitializeEx failed: HRESULT(0x{:08x})",
                hr.0 as u32
            )))
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: Paired with successful `CoInitializeEx` on this thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct LocalAllocBlobGuard(*mut u8);

impl Drop for LocalAllocBlobGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Pointer allocated by DPAPI (`CryptProtectData` / `CryptUnprotectData`).
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.cast::<c_void>())));
            }
        }
    }
}

fn map_com_err(err: windows::core::Error, context: &str) -> WinMutateError {
    let code = (err.code().0 as u32) & 0xFFFF;
    if code == ERROR_ACCESS_DENIED.0 || err.code().0 as u32 == 0x8007_0005 {
        WinMutateError::AccessDenied(format!("{context}: {err}"))
    } else {
        WinMutateError::ComError(format!("{context}: {err}"))
    }
}

struct TaskFolderSession {
    folder: windows::Win32::System::TaskScheduler::ITaskFolder,
    service: ITaskService,
    _com: ComApartmentGuard,
}

fn connect_task_root_folder() -> Result<TaskFolderSession, WinMutateError> {
    let com = ComApartmentGuard::init()?;
    // SAFETY: Creating in-proc TaskScheduler COM object.
    let service: ITaskService = unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
        .map_err(|e| map_com_err(e, "CoCreateInstance(TaskScheduler)"))?;

    let empty = VARIANT::default();
    // SAFETY: Connecting to local Task Scheduler service with empty VARIANTs.
    unsafe { service.Connect(&empty, &empty, &empty, &empty) }
        .map_err(|e| map_com_err(e, "ITaskService::Connect"))?;

    let root_path = BSTR::from("\\");
    // SAFETY: Retrieving root task folder `\\`.
    let folder = unsafe { service.GetFolder(&root_path) }
        .map_err(|e| map_com_err(e, "ITaskService::GetFolder(\\)"))?;

    // Fields drop in declaration order: `folder`, then `service`, then `_com` (`CoUninitialize`).
    Ok(TaskFolderSession {
        folder,
        service,
        _com: com,
    })
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, WinMutateError> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return Err(WinMutateError::InvalidInput(
            "invalid base64 length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let v0 = base64_val(chunk[0])
            .ok_or_else(|| WinMutateError::InvalidInput("invalid base64 character".to_string()))?;
        let v1 = base64_val(chunk[1])
            .ok_or_else(|| WinMutateError::InvalidInput("invalid base64 character".to_string()))?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if pad2 && !pad3 {
            return Err(WinMutateError::InvalidInput("malformed base64 padding".to_string()));
        }
        let v2 = if pad2 {
            0
        } else {
            base64_val(chunk[2]).ok_or_else(|| {
                WinMutateError::InvalidInput("invalid base64 character".to_string())
            })?
        };
        let v3 = if pad3 {
            0
        } else {
            base64_val(chunk[3]).ok_or_else(|| {
                WinMutateError::InvalidInput("invalid base64 character".to_string())
            })?
        };

        let triple = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

impl PrivilegeManager for WinPrivilegeManager {
    fn is_elevated(&self) -> bool {
        let mut token = HANDLE::default();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `OpenProcessToken` opens our token.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
            return false;
        }
        let guard = OwnedHandle(token);

        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        // SAFETY: `guard.0` is valid with `TOKEN_QUERY`; `elevation` matches `TokenElevation`.
        let ok = unsafe {
            GetTokenInformation(
                guard.0,
                TokenElevation,
                Some((&raw mut elevation).cast::<c_void>()),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        }
        .is_ok();

        ok && elevation.TokenIsElevated != 0
    }

    fn install_autostart_task(&self, exe_path: &Path) -> Result<(), WinMutateError> {
        let exe_str = exe_path
            .to_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| WinMutateError::InvalidInput("invalid executable path".to_string()))?;

        let session = connect_task_root_folder()?;

        // Inner block ensures all intermediate task COM proxies drop before `session._com` runs `CoUninitialize()`.
        {
            // SAFETY: Creating a new empty task definition via COM.
            let task_def = unsafe { session.service.NewTask(0) }
                .map_err(|e| map_com_err(e, "ITaskService::NewTask"))?;

            // SAFETY: Configuring highest runlevel & interactive token logon on the task principal.
            unsafe {
                let principal = task_def
                    .Principal()
                    .map_err(|e| map_com_err(e, "ITaskDefinition::Principal"))?;
                principal
                    .SetLogonType(TASK_LOGON_INTERACTIVE_TOKEN)
                    .map_err(|e| map_com_err(e, "IPrincipal::SetLogonType"))?;
                principal
                    .SetRunLevel(TASK_RUNLEVEL_HIGHEST)
                    .map_err(|e| map_com_err(e, "IPrincipal::SetRunLevel"))?;

                let triggers = task_def
                    .Triggers()
                    .map_err(|e| map_com_err(e, "ITaskDefinition::Triggers"))?;
                let _logon_trigger = triggers
                    .Create(TASK_TRIGGER_LOGON)
                    .map_err(|e| map_com_err(e, "ITriggerCollection::Create(LOGON)"))?;

                let actions = task_def
                    .Actions()
                    .map_err(|e| map_com_err(e, "ITaskDefinition::Actions"))?;
                let action = actions
                    .Create(TASK_ACTION_EXEC)
                    .map_err(|e| map_com_err(e, "IActionCollection::Create(EXEC)"))?;
                let exec_action: IExecAction = action
                    .cast()
                    .map_err(|e| map_com_err(e, "IAction::cast::<IExecAction>"))?;
                let bstr_exe = BSTR::from(exe_str);
                exec_action
                    .SetPath(&bstr_exe)
                    .map_err(|e| map_com_err(e, "IExecAction::SetPath"))?;
                let bstr_args = BSTR::from(AUTOSTART_TASK_ARGS);
                exec_action
                    .SetArguments(&bstr_args)
                    .map_err(|e| map_com_err(e, "IExecAction::SetArguments"))?;

                let task_name = BSTR::from(AUTOSTART_TASK_NAME);
                let empty = VARIANT::default();
                session
                    .folder
                    .RegisterTaskDefinition(
                        &task_name,
                        &task_def,
                        TASK_CREATE_OR_UPDATE.0,
                        &empty,
                        &empty,
                        TASK_LOGON_INTERACTIVE_TOKEN,
                        &empty,
                    )
                    .map_err(|e| map_com_err(e, "ITaskFolder::RegisterTaskDefinition"))?;
            }
        }

        Ok(())
    }

    fn remove_autostart_task(&self) -> Result<(), WinMutateError> {
        let session = connect_task_root_folder()?;
        let task_name = BSTR::from(AUTOSTART_TASK_NAME);
        // SAFETY: Deleting registered task from root folder; `session.folder` drops before `session._com`.
        unsafe { session.folder.DeleteTask(&task_name, 0) }
            .map_err(|e| map_com_err(e, "ITaskFolder::DeleteTask"))?;
        Ok(())
    }

    fn is_autostart_installed(&self) -> bool {
        let Ok(session) = connect_task_root_folder() else {
            return false;
        };
        let task_name = BSTR::from(AUTOSTART_TASK_NAME);
        // SAFETY: Checking if task exists in root folder; `IRegisteredTask` drops before `session`.
        unsafe { session.folder.GetTask(&task_name) }.is_ok()
    }

    fn dpapi_encrypt(&self, plain: &str) -> Result<String, WinMutateError> {
        let mut bytes = plain.as_bytes().to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: if bytes.is_empty() {
                std::ptr::null_mut()
            } else {
                bytes.as_mut_ptr()
            },
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        // SAFETY: `in_blob` points to valid UTF-8 bytes; `out_blob` is freed via `LocalAllocBlobGuard`.
        unsafe {
            CryptProtectData(
                &in_blob,
                PCWSTR::null(),
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        }
        .map_err(|e| WinMutateError::Win32Error {
            code: (e.code().0 as u32) & 0xFFFF,
            context: format!("CryptProtectData: {e}"),
        })?;
        let _out_guard = LocalAllocBlobGuard(out_blob.pbData);

        if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            return Err(WinMutateError::Win32Error {
                code: 0,
                context: "CryptProtectData produced empty output".to_string(),
            });
        }

        // SAFETY: `out_blob.pbData` is valid for `out_blob.cbData` bytes until `_out_guard` drops.
        let cipher_slice =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        Ok(base64_encode(cipher_slice))
    }

    fn dpapi_decrypt(&self, b64: &str) -> Result<String, WinMutateError> {
        let mut cipher = base64_decode(b64)?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: cipher.len() as u32,
            pbData: cipher.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        // SAFETY: `in_blob` points to decoded ciphertext bytes; `out_blob` is freed via `LocalAllocBlobGuard`.
        unsafe {
            CryptUnprotectData(
                &in_blob,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        }
        .map_err(|e| WinMutateError::Win32Error {
            code: (e.code().0 as u32) & 0xFFFF,
            context: format!("CryptUnprotectData: {e}"),
        })?;
        let _out_guard = LocalAllocBlobGuard(out_blob.pbData);

        if out_blob.pbData.is_null() {
            return Ok(String::new());
        }

        // SAFETY: `out_blob.pbData` is valid for `out_blob.cbData` bytes until `_out_guard` drops.
        let plain_slice =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        String::from_utf8(plain_slice.to_vec())
            .map_err(|e| WinMutateError::InvalidInput(format!("decrypted DPAPI payload not UTF-8: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dpapi_encrypt_decrypt_roundtrip() {
        let pm = WinPrivilegeManager;
        let secret = "test-api-key-123";
        let cipher = pm
            .dpapi_encrypt(secret)
            .expect("DPAPI encrypt should succeed");
        assert_ne!(cipher, secret);
        assert!(
            !cipher.contains(secret),
            "ciphertext must not contain plaintext"
        );
        let plain = pm
            .dpapi_decrypt(&cipher)
            .expect("DPAPI decrypt should succeed");
        assert_eq!(plain, secret);
    }

    #[test]
    fn test_privilege_elevation_query_and_invalid_b64_rejected() {
        let pm = WinPrivilegeManager;
        let _elevated = pm.is_elevated();
        let err = pm.dpapi_decrypt("not-valid-b64!").unwrap_err();
        assert!(matches!(err, WinMutateError::InvalidInput(_)));
    }

    #[test]
    fn test_autostart_task_uses_empty_arguments_and_com_drops_before_uninit() {
        assert_eq!(AUTOSTART_TASK_ARGS, "");

        use std::cell::RefCell;
        use std::rc::Rc;

        struct DropOrderProbe {
            log: Rc<RefCell<Vec<&'static str>>>,
            label: &'static str,
        }
        impl Drop for DropOrderProbe {
            fn drop(&mut self) {
                self.log.borrow_mut().push(self.label);
            }
        }
        struct OrderedPair {
            _proxy: DropOrderProbe,
            _com: DropOrderProbe,
        }

        let log = Rc::new(RefCell::new(Vec::new()));
        let pair = OrderedPair {
            _proxy: DropOrderProbe {
                log: Rc::clone(&log),
                label: "proxy_release",
            },
            _com: DropOrderProbe {
                log: Rc::clone(&log),
                label: "co_uninitialize",
            },
        };
        drop(pair);
        assert_eq!(*log.borrow(), vec!["proxy_release", "co_uninitialize"]);
    }
}
