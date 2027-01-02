use std::mem::{ManuallyDrop, size_of};
use std::net::IpAddr;
use std::time::Duration;

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SERVICE_DOES_NOT_EXIST,
    RPC_E_CHANGED_MODE, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid, ConvertInterfaceNameToLuidW,
    DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER,
    FreeInterfaceDnsSettings, GetInterfaceDnsSettings, SetInterfaceDnsSettings,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::NetworkManagement::WiFi::{
    WlanCloseHandle, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, WlanSetInterface,
    wlan_intf_opcode_autoconf_enabled,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW,
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_ENUM_PROCESS_INFO, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACTIVE,
    SERVICE_CONTINUE_PENDING, SERVICE_CONTROL_CONTINUE, SERVICE_CONTROL_PAUSE,
    SERVICE_CONTROL_STOP, SERVICE_PAUSE_CONTINUE, SERVICE_PAUSE_PENDING, SERVICE_PAUSED,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_WIN32,
    StartServiceW,
};
use windows::Win32::System::Variant::{VARIANT, VT_BSTR, VT_I4, VariantClear};
use windows::Win32::System::Wmi::{
    IWbemLocator, IWbemServices, WBEM_FLAG_CREATE_OR_UPDATE, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_GENERIC_FLAG_TYPE, WBEM_INFINITE, WbemLocator,
};
use windows::core::{BSTR, GUID, PCWSTR, PWSTR};

use super::adapter::find_adapter_class_subkey;
use super::process::{lower_process_priority_impl, resume_process_impl, suspend_process_impl};
use super::{
    DnsBackup, FocusModeBackup, QosApplyBackup, RunningServiceInfo, ServiceBackup,
    SuspendedProcessRecord, SystemMutator, WifiAutoconfBackup, WinMutateError, exe_basename,
    read_wide_ptr, to_wide_null,
};

const QOS_REG_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\QoS";
const QOS_NLA_VALUE: &str = "Do not use NLA";
const UPDATE_SERVICES: &[&str] = &["DoSvc", "UsoSvc", "BITS", "wuauserv"];
const RPC_C_AUTHN_WINNT: u32 = 10;
const RPC_C_AUTHZ_NONE: u32 = 0;

#[derive(Debug, Default, Clone, Copy)]
pub struct WinSystemMutator;

struct ComGuard(bool);

impl ComGuard {
    fn init_mta() -> Result<Self, WinMutateError> {
        // SAFETY: Initializes COM MTA; `RPC_E_CHANGED_MODE` reuses existing thread apartment.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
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

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: Paired with successful `CoInitializeEx` on this thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct OwnedVariant(VARIANT);

impl OwnedVariant {
    fn from_str(s: &str) -> Self {
        let bstr = BSTR::from(s);
        let mut v = VARIANT::default();
        // SAFETY: `v` is zeroed `VARIANT`; `ManuallyDrop` transfers ownership of `bstr` to `VariantClear`.
        unsafe {
            let inner = &mut *v.Anonymous.Anonymous;
            inner.vt = VT_BSTR;
            inner.Anonymous.bstrVal = ManuallyDrop::new(bstr);
        }
        Self(v)
    }

    fn from_i32(val: i32) -> Self {
        let mut v = VARIANT::default();
        // SAFETY: `v` is zeroed `VARIANT`.
        unsafe {
            let inner = &mut *v.Anonymous.Anonymous;
            inner.vt = VT_I4;
            inner.Anonymous.lVal = val;
        }
        Self(v)
    }

    fn as_string(&self) -> Option<String> {
        // SAFETY: Inspecting discriminant `vt` of a valid initialized `VARIANT`.
        unsafe {
            let inner = &*self.0.Anonymous.Anonymous;
            if inner.vt == VT_BSTR {
                let bstr: &BSTR = &inner.Anonymous.bstrVal;
                Some(String::from_utf16_lossy(bstr))
            } else {
                None
            }
        }
    }
}

impl Drop for OwnedVariant {
    fn drop(&mut self) {
        // SAFETY: Clears any `BSTR` or COM payload held in `self.0`.
        unsafe {
            let _ = VariantClear(&mut self.0);
        }
    }
}

struct OwnedScHandle(SC_HANDLE);

impl Drop for OwnedScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: Valid `SC_HANDLE` returned by `OpenSCManagerW` or `OpenServiceW`.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: Valid `HKEY` returned by `RegOpenKeyExW` or `RegCreateKeyExW`.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn map_win32_code(code: u32, context: &str) -> WinMutateError {
    if code == ERROR_ACCESS_DENIED.0 {
        WinMutateError::AccessDenied(format!("{context} (ERROR_ACCESS_DENIED)"))
    } else {
        WinMutateError::Win32Error {
            code,
            context: context.to_string(),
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

struct WmiSession {
    services: IWbemServices,
    _com: ComGuard,
}

fn connect_wmi_standard_cimv2() -> Result<WmiSession, WinMutateError> {
    let com = ComGuard::init_mta()?;
    // SAFETY: Creating local WMI locator COM instance.
    let locator: IWbemLocator = unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }
        .map_err(|e| map_com_err(e, "CoCreateInstance(WbemLocator)"))?;

    let ns = BSTR::from(r"root\StandardCimv2");
    let empty = BSTR::new();
    // SAFETY: Connecting to `root\StandardCimv2` WMI namespace.
    let services = unsafe { locator.ConnectServer(&ns, &empty, &empty, &empty, 0, &empty, None) }
        .map_err(|e| map_com_err(e, "IWbemLocator::ConnectServer(root\\StandardCimv2)"))?;

    // SAFETY: Setting impersonation blanket on WMI proxy as required by WMI COM documentation.
    unsafe {
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
    .map_err(|e| map_com_err(e, "CoSetProxyBlanket"))?;

    // Drop `locator` before returning so only `services` and `_com` remain;
    // `services` drops before `_com` (`CoUninitialize`) by struct field declaration order.
    drop(locator);
    Ok(WmiSession {
        services,
        _com: com,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NlaRestoreAction {
    DeleteValue,
    SetSz(String),
}

pub(crate) fn plan_nla_restore_action(previous_nla: Option<&str>) -> NlaRestoreAction {
    match previous_nla {
        Some(prev) => NlaRestoreAction::SetSz(prev.to_string()),
        None => NlaRestoreAction::DeleteValue,
    }
}

fn read_existing_nla_value(hkey: HKEY, val_w: &[u16]) -> Result<Option<String>, WinMutateError> {
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len = 0u32;
    // SAFETY: Querying size and type of `Do not use NLA`.
    let q_err = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if q_err == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if q_err != WIN32_ERROR(0) {
        return Err(map_win32_code(q_err.0, "RegQueryValueExW(Do not use NLA)"));
    }

    if reg_type == REG_SZ {
        let units = (byte_len as usize).div_ceil(2).max(1);
        let mut buf = vec![0u16; units];
        let mut actual_bytes = (buf.len() * 2) as u32;
        let q2 = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val_w.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(buf.as_mut_ptr().cast::<u8>()),
                Some(&mut actual_bytes),
            )
        };
        if q2 != WIN32_ERROR(0) {
            return Err(map_win32_code(q2.0, "RegQueryValueExW(Do not use NLA)"));
        }
        let read_units = ((actual_bytes as usize) / 2).min(buf.len());
        let end = buf[..read_units]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(read_units);
        return Ok(Some(String::from_utf16_lossy(&buf[..end])));
    }

    if reg_type == REG_DWORD && byte_len == size_of::<u32>() as u32 {
        let mut dword_val = 0u32;
        let mut actual_bytes = size_of::<u32>() as u32;
        let q2 = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val_w.as_ptr()),
                None,
                Some(&mut reg_type),
                Some((&raw mut dword_val).cast::<u8>()),
                Some(&mut actual_bytes),
            )
        };
        if q2 != WIN32_ERROR(0) {
            return Err(map_win32_code(q2.0, "RegQueryValueExW(Do not use NLA)"));
        }
        return Ok(Some(dword_val.to_string()));
    }

    Ok(None)
}

fn backup_and_set_qos_nla() -> Result<Option<String>, WinMutateError> {
    let key_w = to_wide_null(QOS_REG_KEY);
    let val_w = to_wide_null(QOS_NLA_VALUE);
    let mut hkey = HKEY::default();
    // SAFETY: Creating/opening `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\QoS`.
    let open_err = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            Some(0),
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    };
    if open_err != WIN32_ERROR(0) {
        return Err(map_win32_code(open_err.0, "RegCreateKeyExW(Tcpip\\QoS)"));
    }
    let key_guard = OwnedRegKey(hkey);

    let previous = read_existing_nla_value(key_guard.0, &val_w)?;

    let data_w = to_wide_null("1");
    let bytes =
        unsafe { std::slice::from_raw_parts(data_w.as_ptr().cast::<u8>(), data_w.len() * 2) };
    let set_err = unsafe {
        RegSetValueExW(
            key_guard.0,
            PCWSTR(val_w.as_ptr()),
            Some(0),
            REG_SZ,
            Some(bytes),
        )
    };
    if set_err != WIN32_ERROR(0) {
        return Err(map_win32_code(set_err.0, "RegSetValueExW(Do not use NLA)"));
    }

    Ok(previous)
}

fn restore_qos_nla(previous_nla: Option<&str>) -> Result<(), WinMutateError> {
    let key_w = to_wide_null(QOS_REG_KEY);
    let val_w = to_wide_null(QOS_NLA_VALUE);

    match plan_nla_restore_action(previous_nla) {
        NlaRestoreAction::DeleteValue => {
            let mut hkey = HKEY::default();
            let open_err = unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(key_w.as_ptr()),
                    Some(0),
                    KEY_WRITE,
                    &mut hkey,
                )
            };
            if open_err == ERROR_FILE_NOT_FOUND {
                return Ok(());
            }
            if open_err != WIN32_ERROR(0) {
                return Err(map_win32_code(open_err.0, "RegOpenKeyExW(Tcpip\\QoS)"));
            }
            let key_guard = OwnedRegKey(hkey);
            let del_err = unsafe { RegDeleteValueW(key_guard.0, PCWSTR(val_w.as_ptr())) };
            if del_err != WIN32_ERROR(0) && del_err != ERROR_FILE_NOT_FOUND {
                return Err(map_win32_code(
                    del_err.0,
                    "RegDeleteValueW(Do not use NLA)",
                ));
            }
            Ok(())
        }
        NlaRestoreAction::SetSz(prev_val) => {
            let mut hkey = HKEY::default();
            let open_err = unsafe {
                RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(key_w.as_ptr()),
                    Some(0),
                    None,
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    None,
                    &mut hkey,
                    None,
                )
            };
            if open_err != WIN32_ERROR(0) {
                return Err(map_win32_code(open_err.0, "RegCreateKeyExW(Tcpip\\QoS)"));
            }
            let key_guard = OwnedRegKey(hkey);
            let data_w = to_wide_null(&prev_val);
            let bytes = unsafe {
                std::slice::from_raw_parts(data_w.as_ptr().cast::<u8>(), data_w.len() * 2)
            };
            let set_err = unsafe {
                RegSetValueExW(
                    key_guard.0,
                    PCWSTR(val_w.as_ptr()),
                    Some(0),
                    REG_SZ,
                    Some(bytes),
                )
            };
            if set_err != WIN32_ERROR(0) {
                return Err(map_win32_code(set_err.0, "RegSetValueExW(Do not use NLA)"));
            }
            Ok(())
        }
    }
}

fn delete_active_qos_policies(
    services: &IWbemServices,
    policy_names: &[String],
) -> Result<(), WinMutateError> {
    let lang = BSTR::from("WQL");
    let query =
        BSTR::from("SELECT * FROM MSFT_NetQosPolicySettingData WHERE PolicyStore = 'ActiveStore'");
    // SAFETY: Enumerating ActiveStore QoS policies via WQL.
    let enum_obj = unsafe {
        services.ExecQuery(
            &lang,
            &query,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .map_err(|e| map_com_err(e, "IWbemServices::ExecQuery(ActiveStore QoS)"))?;

    let mut objects = [None];
    let mut returned = 0u32;
    loop {
        // SAFETY: Reading one WMI object at a time from enumerator.
        let hr = unsafe { enum_obj.Next(WBEM_INFINITE, &mut objects, &mut returned) };
        if hr.0 != 0 || returned == 0 {
            break;
        }
        if let Some(inst) = objects[0].take() {
            let w_name = to_wide_null("Name");
            let mut v_name = OwnedVariant(VARIANT::default());
            let name_ok =
                unsafe { inst.Get(PCWSTR(w_name.as_ptr()), 0, &mut v_name.0, None, None) }.is_ok();
            let matches = if name_ok {
                if let Some(name) = v_name.as_string() {
                    policy_names.iter().any(|p| p == &name)
                        || (policy_names.is_empty() && name.starts_with("DPing_"))
                } else {
                    false
                }
            } else {
                false
            };

            if matches {
                let w_relpath = to_wide_null("__RELPATH");
                let mut v_rel = OwnedVariant(VARIANT::default());
                if unsafe { inst.Get(PCWSTR(w_relpath.as_ptr()), 0, &mut v_rel.0, None, None) }
                    .is_ok()
                {
                    if let Some(relpath) = v_rel.as_string() {
                        let bstr_path = BSTR::from(relpath.as_str());
                        let _ = unsafe {
                            services.DeleteInstance(&bstr_path, Default::default(), None, None)
                        };
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) trait QosOps {
    fn backup_and_set_nla(&mut self) -> Result<Option<String>, WinMutateError>;
    fn create_policy(
        &mut self,
        policy_name: &str,
        exe_name: &str,
        dscp_value: i32,
        throttle_bps: Option<u64>,
    ) -> Result<(), WinMutateError>;
    fn delete_policies(&mut self, names: &[String]) -> Result<(), WinMutateError>;
    fn restore_nla(&mut self, previous: Option<&str>) -> Result<(), WinMutateError>;
}

struct WinQosOps<'a> {
    services: &'a IWbemServices,
}

impl QosOps for WinQosOps<'_> {
    fn backup_and_set_nla(&mut self) -> Result<Option<String>, WinMutateError> {
        backup_and_set_qos_nla()
    }

    fn create_policy(
        &mut self,
        policy_name: &str,
        exe_name: &str,
        dscp_value: i32,
        throttle_bps: Option<u64>,
    ) -> Result<(), WinMutateError> {
        create_active_qos_policy(self.services, policy_name, exe_name, dscp_value, throttle_bps)
    }

    fn delete_policies(&mut self, names: &[String]) -> Result<(), WinMutateError> {
        if names.is_empty() {
            return Ok(());
        }
        delete_active_qos_policies(self.services, names)
    }

    fn restore_nla(&mut self, previous: Option<&str>) -> Result<(), WinMutateError> {
        restore_qos_nla(previous)
    }
}

pub(crate) fn apply_active_qos_with_ops(
    game_exe: &str,
    throttle_exes: &[String],
    ops: &mut impl QosOps,
) -> Result<QosApplyBackup, WinMutateError> {
    if game_exe.trim().is_empty() {
        return Err(WinMutateError::InvalidInput(
            "game_exe cannot be empty".to_string(),
        ));
    }

    let previous_nla_value = ops.backup_and_set_nla()?;
    let mut created = Vec::new();

    let mut attempt_create = |policy_name: String,
                              exe_name: &str,
                              dscp_value: i32,
                              throttle_bps: Option<u64>|
     -> Result<(), WinMutateError> {
        if let Err(err) = ops.create_policy(&policy_name, exe_name, dscp_value, throttle_bps) {
            let _ = ops.delete_policies(&created);
            let _ = ops.restore_nla(previous_nla_value.as_deref());
            return Err(err);
        }
        created.push(policy_name);
        Ok(())
    };

    attempt_create("DPing_Game_High".to_string(), game_exe, 46, None)?;

    for (idx, exe) in throttle_exes.iter().enumerate() {
        if exe.trim().is_empty() {
            continue;
        }
        let policy_name = format!("DPing_Throttle_{idx}");
        // DSCP 8 (CS1 scavenger) + 1 Mbps cap on background bulk hogs.
        attempt_create(policy_name, exe, 8, Some(1_000_000))?;
    }

    Ok(QosApplyBackup {
        policy_names: created,
        previous_nla_value,
    })
}

fn create_active_qos_policy(
    services: &IWbemServices,
    policy_name: &str,
    exe_name: &str,
    dscp_value: i32,
    throttle_bps: Option<u64>,
) -> Result<(), WinMutateError> {
    let class_name = BSTR::from("MSFT_NetQosPolicySettingData");
    let mut class_obj = None;
    // SAFETY: Retrieving CIM class definition for `MSFT_NetQosPolicySettingData`.
    unsafe {
        services.GetObject(
            &class_name,
            Default::default(),
            None,
            Some(&mut class_obj),
            None,
        )
    }
    .map_err(|e| map_com_err(e, "IWbemServices::GetObject(MSFT_NetQosPolicySettingData)"))?;
    let class_obj = class_obj.ok_or_else(|| {
        WinMutateError::ComError("GetObject returned null MSFT_NetQosPolicySettingData".to_string())
    })?;

    // SAFETY: Spawning a new WMI instance from the class template.
    let inst = unsafe { class_obj.SpawnInstance(0) }
        .map_err(|e| map_com_err(e, "IWbemClassObject::SpawnInstance"))?;

    let instance_id = format!("DPing:{policy_name}");
    let props_str = [
        ("InstanceID", instance_id.as_str()),
        ("Name", policy_name),
        ("PolicyStore", "ActiveStore"),
        ("AppPathNameMatchCondition", exe_basename(exe_name)),
    ];
    for (prop, val) in props_str {
        let w_prop = to_wide_null(prop);
        let v = OwnedVariant::from_str(val);
        // SAFETY: `inst` is a live WMI instance and `v` is a valid `VT_BSTR` variant.
        unsafe { inst.Put(PCWSTR(w_prop.as_ptr()), 0, &v.0, 0) }
            .map_err(|e| map_com_err(e, &format!("IWbemClassObject::Put({prop})")))?;
    }

    let w_profile = to_wide_null("NetworkProfile");
    let v_profile = OwnedVariant::from_i32(7); // All (Domain | Private | Public)
    unsafe { inst.Put(PCWSTR(w_profile.as_ptr()), 0, &v_profile.0, 0) }
        .map_err(|e| map_com_err(e, "IWbemClassObject::Put(NetworkProfile)"))?;

    let w_dscp = to_wide_null("DSCPAction");
    let v_dscp = OwnedVariant::from_i32(dscp_value);
    unsafe { inst.Put(PCWSTR(w_dscp.as_ptr()), 0, &v_dscp.0, 0) }
        .map_err(|e| map_com_err(e, "IWbemClassObject::Put(DSCPAction)"))?;

    if let Some(bps) = throttle_bps {
        // WMI CIM uint64 values are passed as VT_BSTR decimal strings.
        let w_throttle = to_wide_null("ThrottleRateActionBitsPerSecond");
        let v_throttle = OwnedVariant::from_str(&bps.to_string());
        unsafe { inst.Put(PCWSTR(w_throttle.as_ptr()), 0, &v_throttle.0, 0) }
            .map_err(|e| map_com_err(e, "IWbemClassObject::Put(ThrottleRateActionBitsPerSecond)"))?;
    }

    // SAFETY: Writing instance into ActiveStore via `PutInstance(WBEM_FLAG_CREATE_OR_UPDATE)`.
    unsafe {
        services.PutInstance(
            &inst,
            WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_CREATE_OR_UPDATE.0),
            None,
            None,
        )
    }
        .map_err(|e| map_com_err(e, &format!("PutInstance({policy_name})")))?;

    Ok(())
}

fn parse_guid_string(s: &str) -> Option<GUID> {
    let trimmed = s.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return None;
    }
    let data1 = u32::from_str_radix(parts[0], 16).ok()?;
    let data2 = u16::from_str_radix(parts[1], 16).ok()?;
    let data3 = u16::from_str_radix(parts[2], 16).ok()?;
    let p3 = u16::from_str_radix(parts[3], 16).ok()?;
    let p4 = u64::from_str_radix(parts[4], 16).ok()?;
    let mut data4 = [0u8; 8];
    data4[0] = (p3 >> 8) as u8;
    data4[1] = p3 as u8;
    for i in 0..6 {
        data4[2 + i] = ((p4 >> ((5 - i) * 8)) & 0xFF) as u8;
    }
    Some(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

fn format_guid_braced(guid: &GUID) -> String {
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

fn resolve_interface_guid(if_luid_or_name: &str) -> Result<GUID, WinMutateError> {
    if let Some(guid) = parse_guid_string(if_luid_or_name) {
        return Ok(guid);
    }

    let mut luid = NET_LUID_LH::default();
    if let Ok(raw_val) = if_luid_or_name.trim().parse::<u64>() {
        luid.Value = raw_val;
    } else {
        let w_name = to_wide_null(if_luid_or_name);
        // SAFETY: Tries friendly alias (e.g. `"Wi-Fi"`) first, then internal name (e.g. `"wireless_32768"`).
        let alias_err =
            unsafe { ConvertInterfaceAliasToLuid(PCWSTR(w_name.as_ptr()), &mut luid) };
        if alias_err != WIN32_ERROR(0) {
            let err =
                unsafe { ConvertInterfaceNameToLuidW(PCWSTR(w_name.as_ptr()), &mut luid) };
            if err != WIN32_ERROR(0) {
                return Err(WinMutateError::NotFound(format!(
                    "could not resolve interface '{if_luid_or_name}': Win32 error {}",
                    err.0
                )));
            }
        }
    }

    let mut guid = GUID::default();
    // SAFETY: Converts `NET_LUID_LH` to its interface `GUID`.
    let err = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    if err != WIN32_ERROR(0) {
        return Err(map_win32_code(err.0, "ConvertInterfaceLuidToGuid"));
    }
    Ok(guid)
}

pub(crate) fn map_open_service_error(code: u32, svc_name: &str) -> WinMutateError {
    if code == ERROR_ACCESS_DENIED.0 {
        WinMutateError::AccessDenied(format!("OpenServiceW({svc_name}): access denied"))
    } else if code == ERROR_SERVICE_DOES_NOT_EXIST.0 {
        WinMutateError::NotFound(format!("service '{svc_name}' does not exist"))
    } else {
        WinMutateError::Win32Error {
            code,
            context: format!("OpenServiceW({svc_name})"),
        }
    }
}

pub(crate) trait ServiceOps {
    fn open_and_query_state(&mut self, name: &str) -> Result<u32, WinMutateError>;
    fn pause_or_stop_running(&mut self, name: &str) -> Result<bool, WinMutateError>;
    fn continue_paused(&mut self, name: &str) -> Result<(), WinMutateError>;
    fn start_stopped(&mut self, name: &str) -> Result<(), WinMutateError>;
}

struct WinScmOps {
    scm: OwnedScHandle,
}

impl WinScmOps {
    fn open_service(&self, name: &str, access: u32) -> Result<OwnedScHandle, WinMutateError> {
        let w_name = to_wide_null(name);
        // SAFETY: `self.scm.0` is a valid SCM handle.
        let svc = unsafe { OpenServiceW(self.scm.0, PCWSTR(w_name.as_ptr()), access) }
            .map_err(|e| map_open_service_error((e.code().0 as u32) & 0xFFFF, name))?;
        Ok(OwnedScHandle(svc))
    }

    fn query_state(&self, svc: SC_HANDLE, name: &str) -> Result<u32, WinMutateError> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        let status_bytes = unsafe {
            std::slice::from_raw_parts_mut(
                (&raw mut status).cast::<u8>(),
                size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        unsafe {
            QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(status_bytes), &mut needed)
        }
        .map_err(|e| map_win32_code((e.code().0 as u32) & 0xFFFF, &format!("QueryServiceStatusEx({name})")))?;
        Ok(status.dwCurrentState.0)
    }
}

impl ServiceOps for WinScmOps {
    fn open_and_query_state(&mut self, name: &str) -> Result<u32, WinMutateError> {
        let svc = self.open_service(
            name,
            SERVICE_QUERY_STATUS | SERVICE_PAUSE_CONTINUE | SERVICE_STOP | SERVICE_START,
        )?;
        self.query_state(svc.0, name)
    }

    fn pause_or_stop_running(&mut self, name: &str) -> Result<bool, WinMutateError> {
        let svc = self.open_service(
            name,
            SERVICE_QUERY_STATUS | SERVICE_PAUSE_CONTINUE | SERVICE_STOP,
        )?;
        let mut ctrl_status = SERVICE_STATUS::default();
        match unsafe { ControlService(svc.0, SERVICE_CONTROL_PAUSE, &mut ctrl_status) } {
            Ok(()) => Ok(true),
            Err(pause_err) => {
                let pause_code = (pause_err.code().0 as u32) & 0xFFFF;
                if pause_code == ERROR_ACCESS_DENIED.0 {
                    return Err(map_win32_code(
                        pause_code,
                        &format!("ControlService({name}, PAUSE)"),
                    ));
                }
                unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut ctrl_status) }.map_err(
                    |stop_err| {
                        map_win32_code(
                            (stop_err.code().0 as u32) & 0xFFFF,
                            &format!("ControlService({name}, STOP)"),
                        )
                    },
                )?;
                Ok(true)
            }
        }
    }

    fn continue_paused(&mut self, name: &str) -> Result<(), WinMutateError> {
        let svc = self.open_service(name, SERVICE_PAUSE_CONTINUE)?;
        let mut ctrl = SERVICE_STATUS::default();
        unsafe { ControlService(svc.0, SERVICE_CONTROL_CONTINUE, &mut ctrl) }.map_err(|e| {
            map_win32_code(
                (e.code().0 as u32) & 0xFFFF,
                &format!("ControlService({name}, CONTINUE)"),
            )
        })
    }

    fn start_stopped(&mut self, name: &str) -> Result<(), WinMutateError> {
        let svc = self.open_service(name, SERVICE_START)?;
        unsafe { StartServiceW(svc.0, None) }.map_err(|e| {
            map_win32_code(
                (e.code().0 as u32) & 0xFFFF,
                &format!("StartServiceW({name})"),
            )
        })
    }
}

pub(crate) fn pause_update_services_with_ops(
    ops: &mut impl ServiceOps,
) -> Result<Vec<ServiceBackup>, WinMutateError> {
    let mut backups = Vec::new();
    for &svc_name in UPDATE_SERVICES {
        let state = match ops.open_and_query_state(svc_name) {
            Ok(s) => s,
            Err(WinMutateError::NotFound(_)) => continue,
            Err(err) => {
                if !backups.is_empty() {
                    let _ = restore_services_with_ops(&backups, ops, Duration::from_millis(250));
                }
                return Err(err);
            }
        };

        if state == SERVICE_RUNNING.0 {
            match ops.pause_or_stop_running(svc_name) {
                Ok(true) => {
                    backups.push(ServiceBackup {
                        name: svc_name.to_string(),
                        previous_state: "Running".to_string(),
                        previous_start_type: None,
                    });
                }
                Ok(false) => {}
                Err(err) => {
                    if !backups.is_empty() {
                        let _ =
                            restore_services_with_ops(&backups, ops, Duration::from_millis(250));
                    }
                    return Err(err);
                }
            }
        }
    }
    Ok(backups)
}

pub(crate) fn restore_services_with_ops(
    backups: &[ServiceBackup],
    ops: &mut impl ServiceOps,
    poll_interval: Duration,
) -> Result<(), WinMutateError> {
    let mut first_err: Option<WinMutateError> = None;

    for backup in backups {
        if !backup.previous_state.eq_ignore_ascii_case("Running") {
            continue;
        }

        let res = (|| -> Result<(), WinMutateError> {
            let mut state = ops.open_and_query_state(&backup.name)?;
            for _ in 0..10 {
                if state != SERVICE_STOP_PENDING.0 && state != SERVICE_PAUSE_PENDING.0 {
                    break;
                }
                std::thread::sleep(poll_interval);
                state = ops.open_and_query_state(&backup.name)?;
            }

            if state == SERVICE_PAUSED.0 {
                ops.continue_paused(&backup.name)
            } else if state == SERVICE_STOPPED.0 {
                ops.start_stopped(&backup.name)
            } else if state == SERVICE_RUNNING.0
                || state == SERVICE_START_PENDING.0
                || state == SERVICE_CONTINUE_PENDING.0
            {
                Ok(())
            } else {
                Err(WinMutateError::Win32Error {
                    code: state,
                    context: format!(
                        "service '{}' remained in transitional state {state} while restoring",
                        backup.name
                    ),
                })
            }
        })();

        if let Err(err) = res {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }
    }

    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

impl SystemMutator for WinSystemMutator {
    fn apply_active_qos(
        &self,
        game_exe: &str,
        throttle_exes: &[String],
    ) -> Result<QosApplyBackup, WinMutateError> {
        let session = connect_wmi_standard_cimv2()?;
        let mut ops = WinQosOps {
            services: &session.services,
        };
        apply_active_qos_with_ops(game_exe, throttle_exes, &mut ops)
    }

    fn clear_active_qos(
        &self,
        policy_names: &[String],
        previous_nla: Option<&str>,
    ) -> Result<(), WinMutateError> {
        let session = connect_wmi_standard_cimv2()?;
        delete_active_qos_policies(&session.services, policy_names)?;
        restore_qos_nla(previous_nla)?;
        Ok(())
    }

    fn pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError> {
        // SAFETY: Opening local Service Control Manager with connect right.
        let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
            .map_err(|e| map_win32_code((e.code().0 as u32) & 0xFFFF, "OpenSCManagerW"))?;
        let mut ops = WinScmOps {
            scm: OwnedScHandle(scm),
        };
        pause_update_services_with_ops(&mut ops)
    }

    fn restore_services(&self, backups: &[ServiceBackup]) -> Result<(), WinMutateError> {
        if backups.is_empty() {
            return Ok(());
        }
        let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
            .map_err(|e| map_win32_code((e.code().0 as u32) & 0xFFFF, "OpenSCManagerW"))?;
        let mut ops = WinScmOps {
            scm: OwnedScHandle(scm),
        };
        restore_services_with_ops(backups, &mut ops, Duration::from_millis(150))
    }

    fn list_running_services(&self) -> Result<Vec<RunningServiceInfo>, WinMutateError> {
        // SAFETY: Connects to local SCM read-only to enumerate active Win32 services.
        let scm = unsafe {
            OpenSCManagerW(None, None, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)
        }
        .map_err(|e| map_win32_code((e.code().0 as u32) & 0xFFFF, "OpenSCManagerW(ENUM)"))?;
        let scm_guard = OwnedScHandle(scm);

        let mut bytes_needed = 0u32;
        let mut services_returned = 0u32;
        let mut resume_handle = 0u32;
        let _ = unsafe {
            EnumServicesStatusExW(
                scm_guard.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                None,
                &mut bytes_needed,
                &mut services_returned,
                Some(&mut resume_handle),
                PCWSTR::null(),
            )
        };
        if bytes_needed == 0 {
            return Ok(Vec::new());
        }

        let mut buf: Vec<u64> = Vec::new();
        let mut enumerated = false;
        for _ in 0..4 {
            let words = (bytes_needed as usize).div_ceil(size_of::<u64>()).max(1);
            buf.resize(words, 0);
            let byte_len = buf.len() * size_of::<u64>();
            let byte_slice =
                unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), byte_len) };
            resume_handle = 0;
            services_returned = 0;
            match unsafe {
                EnumServicesStatusExW(
                    scm_guard.0,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_ACTIVE,
                    Some(byte_slice),
                    &mut bytes_needed,
                    &mut services_returned,
                    Some(&mut resume_handle),
                    PCWSTR::null(),
                )
            } {
                Ok(()) => {
                    enumerated = true;
                    break;
                }
                Err(err) => {
                    let code = (err.code().0 as u32) & 0xFFFF;
                    if code == ERROR_MORE_DATA.0 {
                        bytes_needed = (byte_len.min(u32::MAX as usize) as u32)
                            .saturating_add(bytes_needed)
                            .saturating_add(4096);
                        continue;
                    }
                    return Err(map_win32_code(code, "EnumServicesStatusExW"));
                }
            }
        }
        if !enumerated {
            return Err(map_win32_code(ERROR_MORE_DATA.0, "EnumServicesStatusExW"));
        }

        let count = services_returned as usize;
        let entries_ptr = buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            // SAFETY: `buf` is 8-byte aligned and holds `count` entries populated by SCM.
            let entry = unsafe { &*entries_ptr.add(idx) };
            let name = unsafe { read_wide_ptr(entry.lpServiceName.0, 260) };
            let display_name = unsafe { read_wide_ptr(entry.lpDisplayName.0, 260) };
            out.push(RunningServiceInfo {
                name,
                display_name,
                pid: entry.ServiceStatusProcess.dwProcessId,
            });
        }
        Ok(out)
    }

    fn stop_services_best_effort(&self, names: &[String]) -> (Vec<ServiceBackup>, Vec<String>) {
        let mut stopped = Vec::new();
        let mut failed = Vec::new();
        if names.is_empty() {
            return (stopped, failed);
        }
        let Ok(scm) = (unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }) else {
            return (stopped, names.to_vec());
        };
        let scm_guard = OwnedScHandle(scm);

        for name in names {
            let w_name = to_wide_null(name);
            let svc = match unsafe {
                OpenServiceW(
                    scm_guard.0,
                    PCWSTR(w_name.as_ptr()),
                    SERVICE_STOP | SERVICE_QUERY_STATUS,
                )
            } {
                Ok(h) => OwnedScHandle(h),
                Err(_) => {
                    failed.push(name.clone());
                    continue;
                }
            };
            let mut ctrl = SERVICE_STATUS::default();
            match unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut ctrl) } {
                Ok(()) => {
                    stopped.push(ServiceBackup {
                        name: name.clone(),
                        previous_state: "Running".to_string(),
                        previous_start_type: None,
                    });
                }
                Err(_) => {
                    failed.push(name.clone());
                }
            }
        }
        (stopped, failed)
    }

    fn lower_process_priority(&self, pid: u32) -> Result<(), WinMutateError> {
        lower_process_priority_impl(pid)
    }

    fn suspend_process(
        &self,
        pid: u32,
        creation_time_100ns: u64,
        name: &str,
    ) -> Result<SuspendedProcessRecord, WinMutateError> {
        suspend_process_impl(pid, creation_time_100ns, name)
    }

    fn resume_process(&self, rec: &SuspendedProcessRecord) -> Result<(), WinMutateError> {
        resume_process_impl(rec)
    }

    fn set_adapter_power_saving(
        &self,
        if_luid: &str,
        disable: bool,
    ) -> Result<Option<(String, String)>, WinMutateError> {
        let guid = resolve_interface_guid(if_luid)?;
        let guid_str = format_guid_braced(&guid);
        let sub_path = find_adapter_class_subkey(&guid_str).ok_or_else(|| {
            WinMutateError::NotFound(format!("registry class subkey for adapter {guid_str} not found"))
        })?;

        let sub_w = to_wide_null(&sub_path);
        let mut hkey = HKEY::default();
        let err = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(sub_w.as_ptr()),
                Some(0),
                KEY_READ | KEY_WRITE,
                &mut hkey,
            )
        };
        if err != WIN32_ERROR(0) {
            return Err(map_win32_code(err.0, "RegOpenKeyExW(AdapterClass)"));
        }
        let guard = OwnedRegKey(hkey);

        let val_name = to_wide_null("PnPCapabilities");
        let mut reg_type = REG_VALUE_TYPE::default();
        let mut prev_val = 0u32;
        let mut byte_len = size_of::<u32>() as u32;
        let prev_exists = unsafe {
            RegQueryValueExW(
                guard.0,
                PCWSTR(val_name.as_ptr()),
                None,
                Some(&mut reg_type),
                Some((&raw mut prev_val).cast::<u8>()),
                Some(&mut byte_len),
            )
        } == WIN32_ERROR(0);

        let new_val: u32 = if disable { 0x18 } else { 0 };
        let bytes = new_val.to_le_bytes();
        let set_err = unsafe {
            RegSetValueExW(
                guard.0,
                PCWSTR(val_name.as_ptr()),
                Some(0),
                REG_DWORD,
                Some(&bytes),
            )
        };
        if set_err != WIN32_ERROR(0) {
            return Err(map_win32_code(set_err.0, "RegSetValueExW(PnPCapabilities)"));
        }

        let prev_str = if prev_exists {
            prev_val.to_string()
        } else {
            "0".to_string()
        };
        Ok(Some((if_luid.to_string(), prev_str)))
    }

    fn set_adapter_dns(
        &self,
        if_luid: &str,
        dns_servers: &[IpAddr],
    ) -> Result<DnsBackup, WinMutateError> {
        let guid = resolve_interface_guid(if_luid)?;

        let mut existing = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            ..Default::default()
        };
        struct DnsSettingsGuard(DNS_INTERFACE_SETTINGS, bool);
        impl Drop for DnsSettingsGuard {
            fn drop(&mut self) {
                if self.1 {
                    // SAFETY: `self.0` was populated by `GetInterfaceDnsSettings`.
                    unsafe {
                        FreeInterfaceDnsSettings(&mut self.0);
                    }
                }
            }
        }
        // SAFETY: Querying existing interface DNS configuration for rollback backup.
        let get_err = unsafe { GetInterfaceDnsSettings(guid, &mut existing) };
        let existing_guard = DnsSettingsGuard(existing, get_err == WIN32_ERROR(0));
        let previous_ipv4_dns =
            if existing_guard.1 && !existing_guard.0.NameServer.0.is_null() {
                let raw = unsafe { read_wide_ptr(existing_guard.0.NameServer.0, 1024) };
                raw.split([',', ' '])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            } else {
                Vec::new()
            };
        drop(existing_guard);

        let joined = dns_servers
            .iter()
            .filter(|ip| ip.is_ipv4())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut w_servers = to_wide_null(&joined);
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: DNS_SETTING_NAMESERVER as u64,
            NameServer: PWSTR(w_servers.as_mut_ptr()),
            ..Default::default()
        };

        // SAFETY: `settings` and `w_servers` remain valid for the duration of `SetInterfaceDnsSettings`.
        let set_err = unsafe { SetInterfaceDnsSettings(guid, &settings) };
        if set_err != WIN32_ERROR(0) {
            return Err(map_win32_code(set_err.0, "SetInterfaceDnsSettings"));
        }

        Ok(DnsBackup {
            interface_luid: if_luid.to_string(),
            previous_ipv4_dns,
        })
    }

    fn restore_adapter_dns(&self, backup: &DnsBackup) -> Result<(), WinMutateError> {
        let guid = resolve_interface_guid(&backup.interface_luid)?;
        let joined = backup.previous_ipv4_dns.join(",");
        let mut w_servers = to_wide_null(&joined);
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: DNS_SETTING_NAMESERVER as u64,
            NameServer: PWSTR(w_servers.as_mut_ptr()),
            ..Default::default()
        };

        // SAFETY: `settings` and `w_servers` remain valid for the duration of `SetInterfaceDnsSettings`.
        let set_err = unsafe { SetInterfaceDnsSettings(guid, &settings) };
        if set_err != WIN32_ERROR(0) {
            return Err(map_win32_code(set_err.0, "SetInterfaceDnsSettings(restore)"));
        }
        Ok(())
    }

    fn set_wifi_autoconf(
        &self,
        interface_guid: &str,
        enabled: bool,
    ) -> Result<Option<WifiAutoconfBackup>, WinMutateError> {
        let guid = parse_braced_guid(interface_guid)?;
        let mut negotiated = 0u32;
        let mut client = windows::Win32::Foundation::HANDLE::default();
        // SAFETY: Opens a temporary WLAN API handle closed by `WlanCloseHandle` below.
        let open_err = unsafe { WlanOpenHandle(2, None, &mut negotiated, &mut client) };
        if open_err != 0 {
            return Err(map_win32_code(open_err, "WlanOpenHandle"));
        }
        struct WlanHandleGuard(windows::Win32::Foundation::HANDLE);
        impl Drop for WlanHandleGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = WlanCloseHandle(self.0, None);
                }
            }
        }
        let guard = WlanHandleGuard(client);

        let mut data_size = 0u32;
        let mut data_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: Queries current WLAN AutoConfig enabled boolean (`u32`).
        let q_err = unsafe {
            WlanQueryInterface(
                guard.0,
                &guid,
                wlan_intf_opcode_autoconf_enabled,
                None,
                &mut data_size,
                &mut data_ptr,
                None,
            )
        };
        if q_err != 0 || data_ptr.is_null() || data_size < size_of::<u32>() as u32 {
            if !data_ptr.is_null() {
                unsafe { WlanFreeMemory(data_ptr) };
            }
            return Err(map_win32_code(q_err, "WlanQueryInterface(autoconf)"));
        }
        let prev_val = unsafe { *(data_ptr.cast::<u32>()) };
        unsafe { WlanFreeMemory(data_ptr) };
        let previous_enabled = prev_val != 0;

        if previous_enabled == enabled {
            return Ok(None);
        }

        let new_val: u32 = if enabled { 1 } else { 0 };
        // SAFETY: `new_val` is a live 4-byte `BOOL` matching `wlan_intf_opcode_autoconf_enabled`.
        let set_err = unsafe {
            WlanSetInterface(
                guard.0,
                &guid,
                wlan_intf_opcode_autoconf_enabled,
                size_of::<u32>() as u32,
                (&raw const new_val).cast::<core::ffi::c_void>(),
                None,
            )
        };
        if set_err != 0 {
            return Err(map_win32_code(set_err, "WlanSetInterface(autoconf)"));
        }

        Ok(Some(WifiAutoconfBackup {
            interface_guid: interface_guid.to_string(),
            previous_enabled,
        }))
    }

    fn restore_wifi_autoconf(&self, backup: &WifiAutoconfBackup) -> Result<(), WinMutateError> {
        let _ = self.set_wifi_autoconf(&backup.interface_guid, backup.previous_enabled)?;
        Ok(())
    }

    fn apply_focus_mode(&self) -> Result<Option<FocusModeBackup>, WinMutateError> {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const HIGH_PERF_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
        const SUB_PCIEXPRESS: &str = "501a4d13-42af-4429-9fd1-a8218c268e20";
        const ASPM_SETTING: &str = "ee12f906-d277-404b-b6da-e5fa1a576df5";

        let prev_guid = Command::new("powercfg")
            .args(["/getactivescheme"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .and_then(|out| parse_powercfg_active_guid(&String::from_utf8_lossy(&out.stdout)));

        let mut switched_scheme = None;
        if let Some(ref orig) = prev_guid {
            if !orig.eq_ignore_ascii_case(HIGH_PERF_GUID) {
                if let Ok(status) = Command::new("powercfg")
                    .args(["/setactive", HIGH_PERF_GUID])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status()
                {
                    if status.success() {
                        switched_scheme = Some(orig.clone());
                    }
                }
            }
        }

        // Disable PCIe Link State Power Management (ASPM = 0) on AC to reduce Wi-Fi micro-sleep spikes.
        let _ = Command::new("powercfg")
            .args(["/setacvalueindex", "SCHEME_CURRENT", SUB_PCIEXPRESS, ASPM_SETTING, "0"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let _ = Command::new("powercfg")
            .args(["/setactive", "SCHEME_CURRENT"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        let (had_val, prev_throttle) = read_network_throttling_index();
        let wrote_throttle = write_network_throttling_index(u32::MAX).is_ok();

        if switched_scheme.is_none() && !wrote_throttle {
            return Ok(None);
        }

        Ok(Some(FocusModeBackup {
            previous_power_scheme_guid: switched_scheme,
            previous_network_throttling_index: prev_throttle,
            had_network_throttling_value: had_val,
        }))
    }

    fn restore_focus_mode(&self, backup: &FocusModeBackup) -> Result<(), WinMutateError> {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut first_err: Option<WinMutateError> = None;

        if let Some(ref orig_guid) = backup.previous_power_scheme_guid {
            match Command::new("powercfg")
                .args(["/setactive", orig_guid])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
            {
                Ok(s) if s.success() => {}
                Ok(s) => {
                    first_err = Some(WinMutateError::Win32Error {
                        code: s.code().unwrap_or(1) as u32,
                        context: "powercfg /setactive restore".to_string(),
                    });
                }
                Err(e) => {
                    first_err = Some(WinMutateError::Win32Error {
                        code: 1,
                        context: format!("powercfg restore: {e}"),
                    });
                }
            }
        }

        let reg_res = if backup.had_network_throttling_value {
            if let Some(val) = backup.previous_network_throttling_index {
                write_network_throttling_index(val)
            } else {
                Ok(())
            }
        } else {
            delete_network_throttling_index()
        };
        if let Err(err) = reg_res {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

const MULTIMEDIA_PROFILE_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
const NETWORK_THROTTLING_VALUE: &str = "NetworkThrottlingIndex";

/// Extracts the active Windows power scheme GUID from `powercfg /getactivescheme` output.
pub(crate) fn parse_powercfg_active_guid(output: &str) -> Option<String> {
    for token in output.split_whitespace() {
        let clean = token.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '-');
        if clean.len() == 36
            && clean.as_bytes()[8] == b'-'
            && clean.as_bytes()[13] == b'-'
            && clean.as_bytes()[18] == b'-'
            && clean.as_bytes()[23] == b'-'
            && clean
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return Some(clean.to_ascii_lowercase());
        }
    }
    None
}

fn read_network_throttling_index() -> (bool, Option<u32>) {
    let key_w = to_wide_null(MULTIMEDIA_PROFILE_KEY);
    let val_w = to_wide_null(NETWORK_THROTTLING_VALUE);
    let mut hkey = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    } != WIN32_ERROR(0)
    {
        return (false, None);
    }
    let _guard = OwnedRegKey(hkey);

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut data = 0u32;
    let mut data_len = size_of::<u32>() as u32;
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some((&raw mut data).cast::<u8>()),
            Some(&mut data_len),
        )
    };
    if res == WIN32_ERROR(0) && reg_type == REG_DWORD && data_len == size_of::<u32>() as u32 {
        (true, Some(data))
    } else {
        (false, None)
    }
}

fn write_network_throttling_index(value: u32) -> Result<(), WinMutateError> {
    let key_w = to_wide_null(MULTIMEDIA_PROFILE_KEY);
    let val_w = to_wide_null(NETWORK_THROTTLING_VALUE);
    let mut hkey = HKEY::default();
    let open_err = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            Some(0),
            KEY_WRITE,
            &mut hkey,
        )
    };
    if open_err != WIN32_ERROR(0) {
        return Err(map_win32_code(open_err.0, "RegOpenKeyExW(Multimedia)"));
    }
    let _guard = OwnedRegKey(hkey);

    let bytes = value.to_ne_bytes();
    let set_err = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            Some(0),
            REG_DWORD,
            Some(&bytes),
        )
    };
    if set_err != WIN32_ERROR(0) {
        return Err(map_win32_code(set_err.0, "RegSetValueExW(NetworkThrottlingIndex)"));
    }
    Ok(())
}

fn delete_network_throttling_index() -> Result<(), WinMutateError> {
    let key_w = to_wide_null(MULTIMEDIA_PROFILE_KEY);
    let val_w = to_wide_null(NETWORK_THROTTLING_VALUE);
    let mut hkey = HKEY::default();
    let open_err = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            Some(0),
            KEY_WRITE,
            &mut hkey,
        )
    };
    if open_err != WIN32_ERROR(0) {
        return Ok(());
    }
    let _guard = OwnedRegKey(hkey);
    let del_err = unsafe { RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr())) };
    if del_err != WIN32_ERROR(0) && del_err != ERROR_FILE_NOT_FOUND {
        return Err(map_win32_code(del_err.0, "RegDeleteValueW(NetworkThrottlingIndex)"));
    }
    Ok(())
}

fn parse_braced_guid(raw: &str) -> Result<GUID, WinMutateError> {
    let trimmed = raw.trim().trim_matches(|c| c == '{' || c == '}');
    let hex_only: String = trimmed.chars().filter(|c| *c != '-').collect();
    if hex_only.len() != 32 || !hex_only.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(WinMutateError::InvalidInput(format!(
            "GUID adapter Wi-Fi tidak valid: {raw}"
        )));
    }
    let data1 = u32::from_str_radix(&hex_only[0..8], 16)
        .map_err(|_| WinMutateError::InvalidInput("GUID data1".to_string()))?;
    let data2 = u16::from_str_radix(&hex_only[8..12], 16)
        .map_err(|_| WinMutateError::InvalidInput("GUID data2".to_string()))?;
    let data3 = u16::from_str_radix(&hex_only[12..16], 16)
        .map_err(|_| WinMutateError::InvalidInput("GUID data3".to_string()))?;
    let mut data4 = [0u8; 8];
    for (i, slot) in data4.iter_mut().enumerate() {
        let start = 16 + i * 2;
        *slot = u8::from_str_radix(&hex_only[start..start + 2], 16)
            .map_err(|_| WinMutateError::InvalidInput("GUID data4".to_string()))?;
    }
    Ok(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nla_restore_plan_deletes_when_absent_and_restores_when_present() {
        assert_eq!(plan_nla_restore_action(None), NlaRestoreAction::DeleteValue);
        assert_eq!(
            plan_nla_restore_action(Some("0")),
            NlaRestoreAction::SetSz("0".to_string())
        );
        assert_eq!(
            plan_nla_restore_action(Some("1")),
            NlaRestoreAction::SetSz("1".to_string())
        );
    }

    #[test]
    fn test_apply_active_qos_rolls_back_partial_policies_and_nla_on_failure() {
        #[derive(Default)]
        struct FakeQosOps {
            previous_nla: Option<String>,
            nla_written: Option<String>,
            nla_restored_with: Option<Option<String>>,
            created: Vec<String>,
            deleted: Vec<String>,
            fail_on_policy: Option<String>,
        }

        impl QosOps for FakeQosOps {
            fn backup_and_set_nla(&mut self) -> Result<Option<String>, WinMutateError> {
                self.nla_written = Some("1".to_string());
                Ok(self.previous_nla.clone())
            }

            fn create_policy(
                &mut self,
                policy_name: &str,
                _exe_name: &str,
                _dscp_value: i32,
                _throttle_bps: Option<u64>,
            ) -> Result<(), WinMutateError> {
                if self.fail_on_policy.as_deref() == Some(policy_name) {
                    return Err(WinMutateError::ComError("injected failure".to_string()));
                }
                self.created.push(policy_name.to_string());
                Ok(())
            }

            fn delete_policies(&mut self, names: &[String]) -> Result<(), WinMutateError> {
                self.deleted.extend(names.iter().cloned());
                Ok(())
            }

            fn restore_nla(&mut self, previous: Option<&str>) -> Result<(), WinMutateError> {
                self.nla_restored_with = Some(previous.map(ToString::to_string));
                Ok(())
            }
        }

        let mut ops = FakeQosOps {
            previous_nla: Some("0".to_string()),
            fail_on_policy: Some("DPing_Throttle_1".to_string()),
            ..Default::default()
        };

        let err = apply_active_qos_with_ops(
            "VALORANT-Win64-Shipping.exe",
            &["OneDrive.exe".to_string(), "Steam.exe".to_string()],
            &mut ops,
        )
        .unwrap_err();
        assert!(matches!(err, WinMutateError::ComError(_)));
        assert_eq!(
            ops.created,
            vec!["DPing_Game_High".to_string(), "DPing_Throttle_0".to_string()]
        );
        assert_eq!(
            ops.deleted,
            vec!["DPing_Game_High".to_string(), "DPing_Throttle_0".to_string()]
        );
        assert_eq!(ops.nla_restored_with, Some(Some("0".to_string())));

        // Also verify absent NLA -> None restored (which deletes NLA value) on first-policy failure.
        let mut ops_none = FakeQosOps {
            previous_nla: None,
            fail_on_policy: Some("DPing_Game_High".to_string()),
            ..Default::default()
        };
        let _ = apply_active_qos_with_ops("game.exe", &[], &mut ops_none).unwrap_err();
        assert!(ops_none.deleted.is_empty());
        assert_eq!(ops_none.nla_restored_with, Some(None));
    }

    #[test]
    fn test_pause_update_services_surfaces_access_denied_and_ignores_missing() {
        struct FakeScmOps {
            responses: std::collections::HashMap<String, Result<u32, u32>>,
            paused: Vec<String>,
        }

        impl ServiceOps for FakeScmOps {
            fn open_and_query_state(&mut self, name: &str) -> Result<u32, WinMutateError> {
                match self.responses.get(name) {
                    Some(Ok(state)) => Ok(*state),
                    Some(Err(code)) => Err(map_open_service_error(*code, name)),
                    None => Err(WinMutateError::NotFound(name.to_string())),
                }
            }

            fn pause_or_stop_running(&mut self, name: &str) -> Result<bool, WinMutateError> {
                self.paused.push(name.to_string());
                Ok(true)
            }

            fn continue_paused(&mut self, _name: &str) -> Result<(), WinMutateError> {
                Ok(())
            }

            fn start_stopped(&mut self, _name: &str) -> Result<(), WinMutateError> {
                Ok(())
            }
        }

        // Case 1: ERROR_ACCESS_DENIED (5) must surface Err(AccessDenied), not Ok(vec![])!
        let mut denied_map = std::collections::HashMap::new();
        denied_map.insert("DoSvc".to_string(), Err(ERROR_ACCESS_DENIED.0));
        let mut ops_denied = FakeScmOps {
            responses: denied_map,
            paused: Vec::new(),
        };
        let err = pause_update_services_with_ops(&mut ops_denied).unwrap_err();
        assert!(matches!(err, WinMutateError::AccessDenied(_)));

        // Case 2: ERROR_SERVICE_DOES_NOT_EXIST (1060) is ignored cleanly while Running service pauses.
        let mut mixed_map = std::collections::HashMap::new();
        mixed_map.insert("DoSvc".to_string(), Err(1060));
        mixed_map.insert("UsoSvc".to_string(), Ok(SERVICE_RUNNING.0));
        mixed_map.insert("BITS".to_string(), Ok(SERVICE_STOPPED.0));
        mixed_map.insert("wuauserv".to_string(), Err(1060));
        let mut ops_ok = FakeScmOps {
            responses: mixed_map,
            paused: Vec::new(),
        };
        let backups = pause_update_services_with_ops(&mut ops_ok).expect("missing SKUs ignored");
        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0].name, "UsoSvc");
    }

    #[test]
    fn test_restore_services_continues_after_error_and_handles_pending_states() {
        use std::collections::{HashMap, VecDeque};

        #[derive(Default)]
        struct FakeRestoreOps {
            states: HashMap<String, VecDeque<Result<u32, WinMutateError>>>,
            actions: Vec<String>,
        }

        impl ServiceOps for FakeRestoreOps {
            fn open_and_query_state(&mut self, name: &str) -> Result<u32, WinMutateError> {
                let queue = self.states.get_mut(name).expect("service in test");
                if queue.len() > 1 {
                    queue.pop_front().unwrap()
                } else {
                    queue.front().unwrap().clone()
                }
            }

            fn pause_or_stop_running(&mut self, _name: &str) -> Result<bool, WinMutateError> {
                Ok(false)
            }

            fn continue_paused(&mut self, name: &str) -> Result<(), WinMutateError> {
                if name == "BadSvc" {
                    return Err(WinMutateError::AccessDenied("denied".to_string()));
                }
                self.actions.push(format!("continue:{name}"));
                Ok(())
            }

            fn start_stopped(&mut self, name: &str) -> Result<(), WinMutateError> {
                self.actions.push(format!("start:{name}"));
                Ok(())
            }
        }

        let mut ops = FakeRestoreOps::default();
        // First service fails on continue
        ops.states.insert(
            "BadSvc".to_string(),
            VecDeque::from([Ok(SERVICE_PAUSED.0)]),
        );
        // Second transitions STOP_PENDING -> STOPPED, must be started even though BadSvc failed!
        ops.states.insert(
            "PendingStopSvc".to_string(),
            VecDeque::from([Ok(SERVICE_STOP_PENDING.0), Ok(SERVICE_STOPPED.0)]),
        );
        // Third transitions PAUSE_PENDING -> PAUSED
        ops.states.insert(
            "PendingPauseSvc".to_string(),
            VecDeque::from([Ok(SERVICE_PAUSE_PENDING.0), Ok(SERVICE_PAUSED.0)]),
        );
        // Fourth is START_PENDING, treated as already restoring
        ops.states.insert(
            "StartingSvc".to_string(),
            VecDeque::from([Ok(SERVICE_START_PENDING.0)]),
        );

        let backups = vec![
            ServiceBackup {
                name: "BadSvc".to_string(),
                previous_state: "Running".to_string(),
                previous_start_type: None,
            },
            ServiceBackup {
                name: "PendingStopSvc".to_string(),
                previous_state: "Running".to_string(),
                previous_start_type: None,
            },
            ServiceBackup {
                name: "PendingPauseSvc".to_string(),
                previous_state: "Running".to_string(),
                previous_start_type: None,
            },
            ServiceBackup {
                name: "StartingSvc".to_string(),
                previous_state: "Running".to_string(),
                previous_start_type: None,
            },
        ];

        let err = restore_services_with_ops(&backups, &mut ops, std::time::Duration::from_millis(1))
            .unwrap_err();
        assert!(matches!(err, WinMutateError::AccessDenied(_)));
        assert_eq!(
            ops.actions,
            vec![
                "start:PendingStopSvc".to_string(),
                "continue:PendingPauseSvc".to_string()
            ]
        );
    }

    #[test]
    fn test_pause_update_services_rolls_back_earlier_paused_on_mid_loop_error() {
        struct FakeMidFailOps {
            dosvc_state: u32,
            actions: Vec<String>,
        }

        impl ServiceOps for FakeMidFailOps {
            fn open_and_query_state(&mut self, name: &str) -> Result<u32, WinMutateError> {
                match name {
                    "DoSvc" => Ok(self.dosvc_state),
                    "UsoSvc" => Ok(SERVICE_RUNNING.0),
                    _ => Err(WinMutateError::NotFound(name.to_string())),
                }
            }

            fn pause_or_stop_running(&mut self, name: &str) -> Result<bool, WinMutateError> {
                if name == "DoSvc" {
                    self.dosvc_state = SERVICE_PAUSED.0;
                    self.actions.push("pause:DoSvc".to_string());
                    return Ok(true);
                }
                Err(WinMutateError::AccessDenied("UsoSvc pause denied".to_string()))
            }

            fn continue_paused(&mut self, name: &str) -> Result<(), WinMutateError> {
                if name == "DoSvc" {
                    self.dosvc_state = SERVICE_RUNNING.0;
                }
                self.actions.push(format!("continue:{name}"));
                Ok(())
            }

            fn start_stopped(&mut self, name: &str) -> Result<(), WinMutateError> {
                self.actions.push(format!("start:{name}"));
                Ok(())
            }
        }

        let mut ops = FakeMidFailOps {
            dosvc_state: SERVICE_RUNNING.0,
            actions: Vec::new(),
        };
        let err = pause_update_services_with_ops(&mut ops).unwrap_err();
        assert!(matches!(err, WinMutateError::AccessDenied(_)));
        assert_eq!(ops.dosvc_state, SERVICE_RUNNING.0);
        assert_eq!(
            ops.actions,
            vec!["pause:DoSvc".to_string(), "continue:DoSvc".to_string()]
        );
    }

    #[test]
    fn test_parse_powercfg_active_guid() {
        let sample = "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)";
        assert_eq!(
            parse_powercfg_active_guid(sample),
            Some("381b4222-f694-41f0-9685-ff5bb260df2e".to_string())
        );
        assert_eq!(parse_powercfg_active_guid("invalid output"), None);
    }
}
