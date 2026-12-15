use std::mem::{ManuallyDrop, size_of};
use std::net::IpAddr;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, RPC_E_CHANGED_MODE, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, ConvertInterfaceNameToLuidW, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, FreeInterfaceDnsSettings,
    GetInterfaceDnsSettings, SetInterfaceDnsSettings,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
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
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_CONTINUE,
    SERVICE_CONTROL_PAUSE, SERVICE_CONTROL_STOP, SERVICE_PAUSE_CONTINUE, SERVICE_PAUSED,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
    SERVICE_STOP, SERVICE_STOPPED, StartServiceW,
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
    DnsBackup, ServiceBackup, SuspendedProcessRecord, SystemMutator, WinMutateError, exe_basename,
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

fn connect_wmi_standard_cimv2() -> Result<(ComGuard, IWbemServices), WinMutateError> {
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

    Ok((com, services))
}

fn set_qos_nla_override(enable: bool) -> Result<(), WinMutateError> {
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

    if enable {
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
    } else {
        let _ = unsafe { RegDeleteValueW(key_guard.0, PCWSTR(val_w.as_ptr())) };
    }

    Ok(())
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
        // SAFETY: Converts Windows interface name/alias into `NET_LUID_LH`.
        let err = unsafe { ConvertInterfaceNameToLuidW(PCWSTR(w_name.as_ptr()), &mut luid) };
        if err != WIN32_ERROR(0) {
            return Err(WinMutateError::NotFound(format!(
                "could not resolve interface '{if_luid_or_name}': Win32 error {}",
                err.0
            )));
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

impl SystemMutator for WinSystemMutator {
    fn apply_active_qos(
        &self,
        game_exe: &str,
        throttle_exes: &[String],
    ) -> Result<Vec<String>, WinMutateError> {
        if game_exe.trim().is_empty() {
            return Err(WinMutateError::InvalidInput(
                "game_exe cannot be empty".to_string(),
            ));
        }

        let (_com, services) = connect_wmi_standard_cimv2()?;
        set_qos_nla_override(true)?;

        let mut created = Vec::new();
        let game_policy = "DPing_Game_High".to_string();
        create_active_qos_policy(&services, &game_policy, game_exe, 46, None)?;
        created.push(game_policy);

        for (idx, exe) in throttle_exes.iter().enumerate() {
            if exe.trim().is_empty() {
                continue;
            }
            let policy_name = format!("DPing_Throttle_{idx}");
            // DSCP 8 (CS1 scavenger) + 1 Mbps cap on background bulk hogs.
            create_active_qos_policy(&services, &policy_name, exe, 8, Some(1_000_000))?;
            created.push(policy_name);
        }

        Ok(created)
    }

    fn clear_active_qos(&self, policy_names: &[String]) -> Result<(), WinMutateError> {
        let (_com, services) = connect_wmi_standard_cimv2()?;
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
                let name_ok = unsafe {
                    inst.Get(PCWSTR(w_name.as_ptr()), 0, &mut v_name.0, None, None)
                }
                .is_ok();
                let matches = if name_ok {
                    if let Some(name) = v_name.as_string() {
                        policy_names.iter().any(|p| p == &name) || name.starts_with("DPing_")
                    } else {
                        false
                    }
                } else {
                    false
                };

                if matches {
                    let w_relpath = to_wide_null("__RELPATH");
                    let mut v_rel = OwnedVariant(VARIANT::default());
                    if unsafe {
                        inst.Get(PCWSTR(w_relpath.as_ptr()), 0, &mut v_rel.0, None, None)
                    }
                    .is_ok()
                    {
                        if let Some(relpath) = v_rel.as_string() {
                            let bstr_path = BSTR::from(relpath.as_str());
                            let _ = unsafe { services.DeleteInstance(&bstr_path, Default::default(), None, None) };
                        }
                    }
                }
            }
        }

        let _ = set_qos_nla_override(false);
        Ok(())
    }

    fn pause_update_services(&self) -> Result<Vec<ServiceBackup>, WinMutateError> {
        // SAFETY: Opening local Service Control Manager with connect right.
        let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
            .map_err(|e| map_win32_code((e.code().0 as u32) & 0xFFFF, "OpenSCManagerW"))?;
        let scm_guard = OwnedScHandle(scm);

        let mut backups = Vec::new();
        for &svc_name in UPDATE_SERVICES {
            let w_name = to_wide_null(svc_name);
            let Ok(svc) = (unsafe {
                OpenServiceW(
                    scm_guard.0,
                    PCWSTR(w_name.as_ptr()),
                    SERVICE_QUERY_STATUS | SERVICE_PAUSE_CONTINUE | SERVICE_STOP | SERVICE_START,
                )
            }) else {
                continue;
            };
            let svc_guard = OwnedScHandle(svc);

            let mut status = SERVICE_STATUS_PROCESS::default();
            let mut needed = 0u32;
            let status_bytes = unsafe {
                std::slice::from_raw_parts_mut(
                    (&raw mut status).cast::<u8>(),
                    size_of::<SERVICE_STATUS_PROCESS>(),
                )
            };
            if unsafe {
                QueryServiceStatusEx(
                    svc_guard.0,
                    SC_STATUS_PROCESS_INFO,
                    Some(status_bytes),
                    &mut needed,
                )
            }
            .is_err()
            {
                continue;
            }

            if status.dwCurrentState == SERVICE_RUNNING {
                let mut ctrl_status = SERVICE_STATUS::default();
                let paused = unsafe { ControlService(svc_guard.0, SERVICE_CONTROL_PAUSE, &mut ctrl_status) }
                    .is_ok();
                let stopped = if !paused {
                    unsafe { ControlService(svc_guard.0, SERVICE_CONTROL_STOP, &mut ctrl_status) }
                        .is_ok()
                } else {
                    false
                };
                if paused || stopped {
                    backups.push(ServiceBackup {
                        name: svc_name.to_string(),
                        previous_state: "Running".to_string(),
                        previous_start_type: None,
                    });
                }
            }
        }
        Ok(backups)
    }

    fn restore_services(&self, backups: &[ServiceBackup]) -> Result<(), WinMutateError> {
        let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
            .map_err(|e| map_win32_code((e.code().0 as u32) & 0xFFFF, "OpenSCManagerW"))?;
        let scm_guard = OwnedScHandle(scm);

        for backup in backups {
            if !backup.previous_state.eq_ignore_ascii_case("Running") {
                continue;
            }
            let w_name = to_wide_null(&backup.name);
            let svc = unsafe {
                OpenServiceW(
                    scm_guard.0,
                    PCWSTR(w_name.as_ptr()),
                    SERVICE_QUERY_STATUS | SERVICE_PAUSE_CONTINUE | SERVICE_START,
                )
            }
            .map_err(|e| map_win32_code((e.code().0 as u32) & 0xFFFF, "OpenServiceW"))?;
            let svc_guard = OwnedScHandle(svc);

            let mut status = SERVICE_STATUS_PROCESS::default();
            let mut needed = 0u32;
            let status_bytes = unsafe {
                std::slice::from_raw_parts_mut(
                    (&raw mut status).cast::<u8>(),
                    size_of::<SERVICE_STATUS_PROCESS>(),
                )
            };
            if unsafe {
                QueryServiceStatusEx(
                    svc_guard.0,
                    SC_STATUS_PROCESS_INFO,
                    Some(status_bytes),
                    &mut needed,
                )
            }
            .is_ok()
            {
                if status.dwCurrentState == SERVICE_PAUSED {
                    let mut ctrl = SERVICE_STATUS::default();
                    unsafe { ControlService(svc_guard.0, SERVICE_CONTROL_CONTINUE, &mut ctrl) }
                        .map_err(|e| {
                            map_win32_code((e.code().0 as u32) & 0xFFFF, "ControlService(CONTINUE)")
                        })?;
                } else if status.dwCurrentState == SERVICE_STOPPED {
                    unsafe { StartServiceW(svc_guard.0, None) }.map_err(|e| {
                        map_win32_code((e.code().0 as u32) & 0xFFFF, "StartServiceW")
                    })?;
                }
            }
        }
        Ok(())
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
}
