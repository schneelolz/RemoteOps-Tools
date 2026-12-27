use crate::models::{HostSummaryInput, ListPortsInput, ListServicesInput};
use serde_json::{Value, json};
#[cfg(any(windows, target_os = "linux"))]
use std::collections::HashMap;
#[cfg(windows)]
use std::ffi::OsString;
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(windows)]
use std::os::windows::ffi::OsStringExt;
#[cfg(windows)]
use std::ptr;
#[cfg(any(windows, target_os = "linux"))]
use sysinfo::ProcessesToUpdate;
use sysinfo::{Disks, Networks, System};
#[cfg(any(windows, target_os = "linux"))]
use tool_common::sanitize_command_line;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, NO_ERROR};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    UDP_TABLE_OWNER_PID,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
#[cfg(windows)]
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_QUERY_CONFIG, SERVICE_RUNNING, SERVICE_STATE_ALL,
    SERVICE_STOPPED, SERVICE_WIN32,
};

#[cfg(windows)]
const MAX_WIN32_RETRIES: usize = 4;

/// 分配至少 `byte_len` 字节且满足 8 字节对齐的缓冲区，消除 `Vec<u8>` 强转结构体的对齐 UB。
#[cfg(windows)]
fn alloc_aligned_u64(byte_len: usize) -> Vec<u64> {
    let words = byte_len.div_ceil(std::mem::size_of::<u64>()).max(1);
    vec![0u64; words]
}

#[cfg(windows)]
fn buffer_byte_len(buf: &[u64]) -> usize {
    std::mem::size_of_val(buf)
}

/// 在调用 `slice::from_raw_parts` 前校验缓冲区字节长度，返回可安全读取的条目数上限。
#[cfg(windows)]
fn bounded_table_entries(
    buf_bytes: usize,
    table_field_offset: usize,
    row_size: usize,
    reported_entries: u32,
) -> usize {
    if row_size == 0 || buf_bytes < table_field_offset {
        return 0;
    }
    let max_fit = (buf_bytes - table_field_offset) / row_size;
    (reported_entries as usize).min(max_fit)
}

pub async fn host_summary(input: HostSummaryInput) -> Result<Value, (&'static str, String)> {
    let include_networks = input.include_networks.unwrap_or(true);
    tokio::task::spawn_blocking(move || {
        let mut sys = System::new();
        sys.refresh_memory();
        sys.refresh_cpu_usage();
        std::thread::sleep(std::time::Duration::from_millis(200));
        sys.refresh_cpu_usage();

        let disks = Disks::new_with_refreshed_list();
        let disk_list: Vec<Value> = disks
            .iter()
            .map(|d| {
                let total = d.total_space();
                let avail = d.available_space();
                let used_pct = if total > 0 {
                    ((total.saturating_sub(avail)) as f64 / total as f64) * 100.0
                } else {
                    0.0
                };
                json!({
                    "mount": d.mount_point().to_string_lossy(),
                    "name": d.name().to_string_lossy(),
                    "fs": d.file_system().to_string_lossy(),
                    "total_gb": round2(total as f64 / 1_073_741_824.0),
                    "available_gb": round2(avail as f64 / 1_073_741_824.0),
                    "used_percent": round2(used_pct),
                })
            })
            .collect();

        let networks_out = if include_networks {
            let nets = Networks::new_with_refreshed_list();
            nets.iter()
                .map(|(iface, data)| {
                    let ips: Vec<String> = data
                        .ip_networks()
                        .iter()
                        .map(|ip| format!("{}/{}", ip.addr, ip.prefix))
                        .collect();
                    json!({
                        "interface": iface,
                        "ips": ips,
                    })
                })
                .filter(|v| v["ips"].as_array().is_some_and(|arr| !arr.is_empty()))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        let total_mem = sys.total_memory();
        let avail_mem = sys.available_memory();
        let used_mem = total_mem.saturating_sub(avail_mem);

        Ok(json!({
            "ok": true,
            "hostname": System::host_name(),
            "os": System::long_os_version().or_else(System::os_version),
            "arch": std::env::consts::ARCH,
            "uptime_secs": System::uptime(),
            "cpu": {
                "logical_cores": sys.cpus().len(),
                "usage_percent": round2(f64::from(sys.global_cpu_usage())),
            },
            "memory": {
                "total_mb": total_mem / 1_048_576,
                "used_mb": used_mem / 1_048_576,
                "available_mb": avail_mem / 1_048_576,
                "used_percent": if total_mem > 0 { round2((used_mem as f64 / total_mem as f64) * 100.0) } else { 0.0 },
            },
            "disks": disk_list,
            "networks": networks_out,
        }))
    })
    .await
    .map_err(|e| ("internal_error", format!("系统信息采集线程异常：{e}")))?
}

pub async fn list_services(input: ListServicesInput) -> Result<Value, (&'static str, String)> {
    tokio::task::spawn_blocking(move || list_services_sync(&input))
        .await
        .map_err(|e| ("internal_error", format!("服务枚举线程异常：{e}")))?
}

#[cfg(windows)]
fn list_services_sync(input: &ListServicesInput) -> Result<Value, (&'static str, String)> {
    let limit = input.limit.unwrap_or(200).clamp(1, 1000);
    let name_filter = input
        .name_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let state_filter = input
        .state_filter
        .as_deref()
        .map(str::trim)
        .unwrap_or("all")
        .to_ascii_lowercase();

    unsafe {
        let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm == 0 {
            return Err((
                "win32_error",
                format!(
                    "打开 Windows 服务管理器失败：{}",
                    std::io::Error::last_os_error()
                ),
            ));
        }

        let result = (|| {
            let mut bytes_needed = 0u32;
            let mut services_returned = 0u32;
            let mut resume_handle = 0u32;

            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                ptr::null_mut(),
                0,
                &mut bytes_needed,
                &mut services_returned,
                &mut resume_handle,
                ptr::null(),
            );

            if bytes_needed == 0 {
                return Ok(json!({ "ok": true, "count": 0, "truncated": false, "services": [] }));
            }

            let mut buf = alloc_aligned_u64((bytes_needed as usize).saturating_add(4096));
            let mut out = Vec::new();
            let mut truncated = false;
            let entry_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();

            for _attempt in 0..MAX_WIN32_RETRIES {
                let buf_bytes = buffer_byte_len(&buf);
                let buf_cap_u32 = u32::try_from(buf_bytes).unwrap_or(u32::MAX);
                bytes_needed = 0;
                services_returned = 0;

                let ok = EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    buf.as_mut_ptr() as *mut u8,
                    buf_cap_u32,
                    &mut bytes_needed,
                    &mut services_returned,
                    &mut resume_handle,
                    ptr::null(),
                );
                let more_data = ok == 0
                    && std::io::Error::last_os_error().raw_os_error()
                        == Some(ERROR_MORE_DATA as i32);
                if ok == 0 && !more_data {
                    return Err((
                        "win32_error",
                        format!("枚举 Windows 服务失败：{}", std::io::Error::last_os_error()),
                    ));
                }

                let safe_count = (services_returned as usize).min(buf_bytes / entry_size);
                let entries = std::slice::from_raw_parts(
                    buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                    safe_count,
                );

                for item in entries {
                    let svc_name = wstr_ptr_to_string(item.lpServiceName);
                    let display_name = wstr_ptr_to_string(item.lpDisplayName);

                    if let Some(kw) = &name_filter
                        && !svc_name.to_ascii_lowercase().contains(kw)
                        && !display_name.to_ascii_lowercase().contains(kw)
                    {
                        continue;
                    }

                    let cur_state = item.ServiceStatusProcess.dwCurrentState;
                    let state_str = match cur_state {
                        SERVICE_RUNNING => "running",
                        SERVICE_STOPPED => "stopped",
                        2 => "start_pending",
                        3 => "stop_pending",
                        6 => "paused",
                        _ => "other",
                    };
                    if state_filter != "all" && state_str != state_filter {
                        continue;
                    }

                    if out.len() >= limit {
                        truncated = true;
                        break;
                    }

                    let (start_type, binary_path) = query_service_config(scm, item.lpServiceName);
                    out.push(json!({
                        "name": svc_name,
                        "display_name": display_name,
                        "state": state_str,
                        "pid": item.ServiceStatusProcess.dwProcessId,
                        "start_type": start_type,
                        "binary_path": binary_path,
                    }));
                }

                if truncated || !more_data {
                    break;
                }
                if (bytes_needed as usize) > buf_bytes {
                    buf = alloc_aligned_u64((bytes_needed as usize).saturating_add(4096));
                }
            }

            Ok(json!({
                "ok": true,
                "count": out.len(),
                "truncated": truncated,
                "services": out,
            }))
        })();

        CloseServiceHandle(scm);
        result
    }
}

#[cfg(windows)]
unsafe fn query_service_config(
    scm: windows_sys::Win32::Security::SC_HANDLE,
    svc_name_ptr: *const u16,
) -> (Option<String>, Option<String>) {
    unsafe {
        let svc = OpenServiceW(scm, svc_name_ptr, SERVICE_QUERY_CONFIG);
        if svc == 0 {
            return (None, None);
        }
        let mut needed = 0u32;
        QueryServiceConfigW(svc, ptr::null_mut(), 0, &mut needed);
        let res = if (needed as usize) >= std::mem::size_of::<QUERY_SERVICE_CONFIGW>() {
            let mut buf = alloc_aligned_u64(needed as usize);
            let buf_cap = u32::try_from(buffer_byte_len(&buf)).unwrap_or(u32::MAX);
            if QueryServiceConfigW(
                svc,
                buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
                buf_cap,
                &mut needed,
            ) != 0
                && buffer_byte_len(&buf) >= std::mem::size_of::<QUERY_SERVICE_CONFIGW>()
            {
                let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                let start_type = match cfg.dwStartType {
                    0 => "boot",
                    1 => "system",
                    2 => "auto",
                    3 => "manual",
                    4 => "disabled",
                    _ => "unknown",
                }
                .to_owned();
                let bin_path = wstr_ptr_to_string(cfg.lpBinaryPathName);
                let sanitized_path = if bin_path.is_empty() {
                    None
                } else {
                    Some(sanitize_command_line(&bin_path))
                };
                (Some(start_type), sanitized_path)
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        CloseServiceHandle(svc);
        res
    }
}

pub async fn list_ports(input: ListPortsInput) -> Result<Value, (&'static str, String)> {
    tokio::task::spawn_blocking(move || list_ports_sync(&input))
        .await
        .map_err(|e| ("internal_error", format!("端口枚举线程异常：{e}")))?
}

#[cfg(windows)]
fn list_ports_sync(input: &ListPortsInput) -> Result<Value, (&'static str, String)> {
    let limit = input.limit.unwrap_or(200).clamp(1, 1000);
    let proto_filter = input
        .protocol
        .as_deref()
        .map(str::trim)
        .unwrap_or("all")
        .to_ascii_lowercase();

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let proc_map: HashMap<u32, (String, Option<String>)> = sys
        .processes()
        .iter()
        .map(|(pid, p)| {
            (
                pid.as_u32(),
                (
                    p.name().to_string_lossy().into_owned(),
                    p.exe().map(|e| e.to_string_lossy().into_owned()),
                ),
            )
        })
        .collect();

    let mut entries = Vec::new();
    if proto_filter == "all" || proto_filter == "tcp" {
        collect_tcp4(&mut entries);
        collect_tcp6(&mut entries);
    }
    if proto_filter == "all" || proto_filter == "udp" {
        collect_udp4(&mut entries);
        collect_udp6(&mut entries);
    }

    if let Some(target_port) = input.port {
        entries.retain(|e| e.port == target_port);
    }
    entries.sort_by_key(|e| (e.port, e.protocol, e.pid));

    let truncated = entries.len() > limit;
    let ports: Vec<Value> = entries
        .into_iter()
        .take(limit)
        .map(|e| {
            let (pname, exe) = proc_map
                .get(&e.pid)
                .cloned()
                .unwrap_or_else(|| ("unknown".to_owned(), None));
            json!({
                "protocol": e.protocol,
                "local_addr": e.addr,
                "port": e.port,
                "pid": e.pid,
                "process_name": pname,
                "exe": exe,
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "count": ports.len(),
        "truncated": truncated,
        "ports": ports,
    }))
}

#[cfg(any(windows, target_os = "linux"))]
struct PortEntry {
    protocol: &'static str,
    addr: String,
    port: u16,
    pid: u32,
}

#[cfg(windows)]
fn collect_tcp4(out: &mut Vec<PortEntry>) {
    unsafe {
        let mut size = 0u32;
        if GetExtendedTcpTable(
            ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        ) != ERROR_INSUFFICIENT_BUFFER
        {
            return;
        }
        for _ in 0..MAX_WIN32_RETRIES {
            if size == 0 {
                return;
            }
            let mut buf = alloc_aligned_u64(size as usize);
            let mut cap = u32::try_from(buffer_byte_len(&buf)).unwrap_or(u32::MAX);
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut cap,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if rc == NO_ERROR {
                let buf_bytes = buffer_byte_len(&buf);
                let header_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
                if buf_bytes < std::mem::size_of::<u32>() {
                    return;
                }
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = bounded_table_entries(
                    buf_bytes,
                    header_offset,
                    std::mem::size_of::<MIB_TCPROW_OWNER_PID>(),
                    table.dwNumEntries,
                );
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for r in rows {
                    let ip = Ipv4Addr::from(u32::from_be(r.dwLocalAddr));
                    let port = u16::from_be(r.dwLocalPort as u16);
                    out.push(PortEntry {
                        protocol: "tcp",
                        addr: ip.to_string(),
                        port,
                        pid: r.dwOwningPid,
                    });
                }
                return;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER {
                size = cap.max(size.saturating_add(1024));
                continue;
            }
            return;
        }
    }
}

#[cfg(windows)]
fn collect_tcp6(out: &mut Vec<PortEntry>) {
    unsafe {
        let mut size = 0u32;
        if GetExtendedTcpTable(
            ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        ) != ERROR_INSUFFICIENT_BUFFER
        {
            return;
        }
        for _ in 0..MAX_WIN32_RETRIES {
            if size == 0 {
                return;
            }
            let mut buf = alloc_aligned_u64(size as usize);
            let mut cap = u32::try_from(buffer_byte_len(&buf)).unwrap_or(u32::MAX);
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut cap,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if rc == NO_ERROR {
                let buf_bytes = buffer_byte_len(&buf);
                let header_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
                if buf_bytes < std::mem::size_of::<u32>() {
                    return;
                }
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let count = bounded_table_entries(
                    buf_bytes,
                    header_offset,
                    std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>(),
                    table.dwNumEntries,
                );
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for r in rows {
                    let ip = Ipv6Addr::from(r.ucLocalAddr);
                    let port = u16::from_be(r.dwLocalPort as u16);
                    out.push(PortEntry {
                        protocol: "tcp6",
                        addr: ip.to_string(),
                        port,
                        pid: r.dwOwningPid,
                    });
                }
                return;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER {
                size = cap.max(size.saturating_add(1024));
                continue;
            }
            return;
        }
    }
}

#[cfg(windows)]
fn collect_udp4(out: &mut Vec<PortEntry>) {
    unsafe {
        let mut size = 0u32;
        if GetExtendedUdpTable(
            ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != ERROR_INSUFFICIENT_BUFFER
        {
            return;
        }
        for _ in 0..MAX_WIN32_RETRIES {
            if size == 0 {
                return;
            }
            let mut buf = alloc_aligned_u64(size as usize);
            let mut cap = u32::try_from(buffer_byte_len(&buf)).unwrap_or(u32::MAX);
            let rc = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut cap,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc == NO_ERROR {
                let buf_bytes = buffer_byte_len(&buf);
                let header_offset = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
                if buf_bytes < std::mem::size_of::<u32>() {
                    return;
                }
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = bounded_table_entries(
                    buf_bytes,
                    header_offset,
                    std::mem::size_of::<MIB_UDPROW_OWNER_PID>(),
                    table.dwNumEntries,
                );
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for r in rows {
                    let ip = Ipv4Addr::from(u32::from_be(r.dwLocalAddr));
                    let port = u16::from_be(r.dwLocalPort as u16);
                    out.push(PortEntry {
                        protocol: "udp",
                        addr: ip.to_string(),
                        port,
                        pid: r.dwOwningPid,
                    });
                }
                return;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER {
                size = cap.max(size.saturating_add(1024));
                continue;
            }
            return;
        }
    }
}

#[cfg(windows)]
fn collect_udp6(out: &mut Vec<PortEntry>) {
    unsafe {
        let mut size = 0u32;
        if GetExtendedUdpTable(
            ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != ERROR_INSUFFICIENT_BUFFER
        {
            return;
        }
        for _ in 0..MAX_WIN32_RETRIES {
            if size == 0 {
                return;
            }
            let mut buf = alloc_aligned_u64(size as usize);
            let mut cap = u32::try_from(buffer_byte_len(&buf)).unwrap_or(u32::MAX);
            let rc = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut cap,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc == NO_ERROR {
                let buf_bytes = buffer_byte_len(&buf);
                let header_offset = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
                if buf_bytes < std::mem::size_of::<u32>() {
                    return;
                }
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let count = bounded_table_entries(
                    buf_bytes,
                    header_offset,
                    std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>(),
                    table.dwNumEntries,
                );
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for r in rows {
                    let ip = Ipv6Addr::from(r.ucLocalAddr);
                    let port = u16::from_be(r.dwLocalPort as u16);
                    out.push(PortEntry {
                        protocol: "udp6",
                        addr: ip.to_string(),
                        port,
                        pid: r.dwOwningPid,
                    });
                }
                return;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER {
                size = cap.max(size.saturating_add(1024));
                continue;
            }
            return;
        }
    }
}

#[cfg(windows)]
unsafe fn wstr_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        OsString::from_wide(slice).to_string_lossy().into_owned()
    }
}

/// Linux `/proc/net/*` 单条解析结果（纯数据结构，跨平台编译供单元测试复核）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcNetSocket {
    protocol: &'static str,
    addr: String,
    port: u16,
    inode: u64,
}

/// 解码 Linux `/proc/net/tcp` 与 `/proc/net/udp` 的 8 位十六进制 IPv4 地址（主机字节序）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_ipv4(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 || !hex.is_ascii() {
        return None;
    }
    let raw = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_ne_bytes()))
}

/// 解码 Linux `/proc/net/tcp6` 与 `/proc/net/udp6` 的 32 位十六进制 IPv6 地址（4 个主机字节序 u32）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut octets = [0u8; 16];
    for idx in 0..4 {
        let chunk = &hex[idx * 8..(idx + 1) * 8];
        let word = u32::from_str_radix(chunk, 16).ok()?;
        octets[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    Some(Ipv6Addr::from(octets))
}

/// 解析 `/proc/net/{tcp,tcp6,udp,udp6}` 文本表。
///
/// - `listen_only = true`（TCP/TCP6）时仅保留 `st == 0A`（`TCP_LISTEN`）；
/// - `listen_only = false`（UDP/UDP6）时保留绑定了有效本地端口（`port > 0`）的套接字。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_table(
    content: &str,
    protocol: &'static str,
    ipv6: bool,
    listen_only: bool,
) -> Vec<ProcNetSocket> {
    let mut out = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 || !fields[0].ends_with(':') {
            continue;
        }
        let state_hex = fields[3];
        if listen_only && !state_hex.eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((ip_hex, port_hex)) = fields[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if !listen_only && port == 0 {
            continue;
        }
        let addr = if ipv6 {
            let Some(ip) = parse_proc_ipv6(ip_hex) else {
                continue;
            };
            ip.to_string()
        } else {
            let Some(ip) = parse_proc_ipv4(ip_hex) else {
                continue;
            };
            ip.to_string()
        };
        let inode = fields[9].parse::<u64>().unwrap_or(0);
        out.push(ProcNetSocket {
            protocol,
            addr,
            port,
            inode,
        });
    }
    out
}

/// 从 `/proc/<pid>/fd/<n>` 的符号链接目标提取 `socket:[<inode>]` 的 inode 号。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_socket_inode(link_target: &str) -> Option<u64> {
    let inner = link_target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse::<u64>().ok()
}

/// 从 `/proc/<pid>/cgroup` 内容提取所属 systemd `.service` 名称（兼容 cgroup v2 与 v1 `name=systemd`）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn extract_systemd_service_from_cgroup(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, ':');
        let _id = parts.next()?;
        let controllers = parts.next()?;
        let path = parts.next()?;
        let is_systemd_hierarchy =
            controllers.is_empty() || controllers.split(',').any(|c| c == "name=systemd");
        if !is_systemd_hierarchy {
            continue;
        }
        if let Some(unit) = path
            .split('/')
            .rev()
            .find(|seg| !seg.is_empty() && seg.ends_with(".service"))
        {
            return Some(unit.to_owned());
        }
    }
    None
}

/// `.service` systemd unit 文件关键字段解析结果。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct SystemdUnitMeta {
    description: Option<String>,
    exec_start: Option<String>,
    has_install_section: bool,
}

/// 解析 systemd `.service` unit 文件中的 `Description`、`ExecStart` 与 `[Install]` 标记（支持行尾 `\` 续行）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_systemd_service_unit(content: &str) -> SystemdUnitMeta {
    let mut meta = SystemdUnitMeta::default();
    let mut logical_lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut continuing = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if !continuing && trimmed.is_empty() {
            continue;
        }
        if continuing {
            if let Some(stripped) = trimmed.strip_suffix('\\') {
                if !current.is_empty() && !current.ends_with(' ') {
                    current.push(' ');
                }
                current.push_str(stripped.trim_end());
            } else {
                if !current.is_empty() && !current.ends_with(' ') && !trimmed.is_empty() {
                    current.push(' ');
                }
                current.push_str(trimmed);
                logical_lines.push(std::mem::take(&mut current));
                continuing = false;
            }
        } else if let Some(stripped) = trimmed.strip_suffix('\\') {
            current.push_str(stripped.trim_end());
            continuing = true;
        } else {
            logical_lines.push(trimmed.to_owned());
        }
    }
    if continuing && !current.is_empty() {
        logical_lines.push(current);
    }

    let mut section = String::new();
    for line in logical_lines {
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            section = line[1..line.len() - 1].trim().to_owned();
            if section == "Install" {
                meta.has_install_section = true;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match (section.as_str(), key) {
            ("Unit", "Description") if !val.is_empty() => {
                meta.description = Some(val.to_owned());
            }
            ("Service", "ExecStart") => {
                if val.is_empty() {
                    // systemd 规范允许使用空 ExecStart= 重置先前定义
                    meta.exec_start = None;
                } else {
                    meta.exec_start = Some(val.to_owned());
                }
            }
            _ => {}
        }
    }

    meta
}

/// 从 `/proc/<pid>/stat` 提取父进程 PID（跳过括号包裹、可能包含空格和 `)` 的进程名字段）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_stat_ppid(stat_content: &str) -> Option<u32> {
    let close_idx = stat_content.rfind(')')?;
    let rest = stat_content.get(close_idx + 1..)?.trim_start();
    // 括号之后依次为 state (0)、ppid (1)、pgrp (2)...
    rest.split_whitespace().nth(1)?.parse::<u32>().ok()
}

/// 在同一 systemd 服务的活跃 PID 集合中挑出主进程 PID：优先选择父进程不在同服务内的最小 PID，兜底取最小 PID。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn select_primary_service_pid(pids: &[u32], ppid_map: &std::collections::HashMap<u32, u32>) -> u32 {
    let pid_set: std::collections::HashSet<u32> = pids.iter().copied().collect();
    pids.iter()
        .copied()
        .filter(|pid| ppid_map.get(pid).is_none_or(|ppid| !pid_set.contains(ppid)))
        .min()
        .or_else(|| pids.iter().copied().min())
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn collect_linux_enabled_units() -> std::collections::HashSet<String> {
    let mut enabled = std::collections::HashSet::new();
    for base in ["/etc/systemd/system", "/run/systemd/system"] {
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        for entry in entries.flatten() {
            let dir_name = entry.file_name();
            let dir_str = dir_name.to_string_lossy();
            if !dir_str.ends_with(".wants") && !dir_str.ends_with(".requires") {
                continue;
            }
            let Ok(sub_entries) = std::fs::read_dir(entry.path()) else {
                continue;
            };
            for sub in sub_entries.flatten() {
                let name = sub.file_name().to_string_lossy().into_owned();
                if name.ends_with(".service") {
                    enabled.insert(name);
                }
                if let Ok(target) = std::fs::read_link(sub.path())
                    && let Some(target_name) = target.file_name().and_then(|n| n.to_str())
                    && target_name.ends_with(".service")
                {
                    enabled.insert(target_name.to_owned());
                }
            }
        }
    }
    enabled
}

#[cfg(target_os = "linux")]
struct LinuxUnitRecord {
    meta: SystemdUnitMeta,
    masked: bool,
    transient: bool,
}

#[cfg(target_os = "linux")]
fn scan_linux_active_service_pids() -> (HashMap<String, Vec<u32>>, HashMap<u32, u32>) {
    let mut service_pids: HashMap<String, Vec<u32>> = HashMap::new();
    let mut ppid_map: HashMap<u32, u32> = HashMap::new();

    let Ok(proc_entries) = std::fs::read_dir("/proc") else {
        return (service_pids, ppid_map);
    };
    for entry in proc_entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        if let Ok(cgroup_text) = std::fs::read_to_string(proc_dir.join("cgroup"))
            && let Some(unit) = extract_systemd_service_from_cgroup(&cgroup_text)
        {
            service_pids.entry(unit).or_default().push(pid);
            if let Ok(stat_text) = std::fs::read_to_string(proc_dir.join("stat"))
                && let Some(ppid) = parse_proc_stat_ppid(&stat_text)
            {
                ppid_map.insert(pid, ppid);
            }
        }
    }
    (service_pids, ppid_map)
}

#[cfg(target_os = "linux")]
fn list_services_sync(input: &ListServicesInput) -> Result<Value, (&'static str, String)> {
    const UNIT_DIRS: [&str; 4] = [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ];

    let limit = input.limit.unwrap_or(200).clamp(1, 1000);
    let name_filter = input
        .name_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let state_filter = input
        .state_filter
        .as_deref()
        .map(str::trim)
        .unwrap_or("all")
        .to_ascii_lowercase();

    let enabled_units = collect_linux_enabled_units();
    let mut units: std::collections::BTreeMap<String, LinuxUnitRecord> =
        std::collections::BTreeMap::new();

    for dir in UNIT_DIRS {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if !file_name.ends_with(".service") || file_name.ends_with("@.service") {
                continue;
            }
            if units.contains_key(&file_name) {
                continue;
            }
            let path = entry.path();
            let Ok(sym_meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if sym_meta.file_type().is_dir() {
                continue;
            }
            let masked = sym_meta.file_type().is_symlink()
                && std::fs::read_link(&path).is_ok_and(|t| t == std::path::Path::new("/dev/null"));
            let meta = if masked {
                SystemdUnitMeta::default()
            } else {
                match std::fs::read_to_string(&path) {
                    Ok(content) => parse_systemd_service_unit(&content),
                    Err(_) => continue,
                }
            };
            units.insert(
                file_name,
                LinuxUnitRecord {
                    meta,
                    masked,
                    transient: false,
                },
            );
        }
    }

    let (active_pids, ppid_map) = scan_linux_active_service_pids();
    for unit_name in active_pids.keys() {
        units
            .entry(unit_name.clone())
            .or_insert_with(|| LinuxUnitRecord {
                meta: SystemdUnitMeta::default(),
                masked: false,
                transient: true,
            });
    }

    let mut out = Vec::new();
    let mut truncated = false;

    for (svc_name, record) in units {
        let display_name = record.meta.description.unwrap_or_else(|| {
            svc_name
                .strip_suffix(".service")
                .unwrap_or(&svc_name)
                .to_owned()
        });

        if let Some(kw) = &name_filter
            && !svc_name.to_ascii_lowercase().contains(kw)
            && !display_name.to_ascii_lowercase().contains(kw)
        {
            continue;
        }

        let (state_str, pid) = match active_pids.get(&svc_name) {
            Some(pids) if !pids.is_empty() => {
                ("running", select_primary_service_pid(pids, &ppid_map))
            }
            _ => ("stopped", 0),
        };
        if state_filter != "all" && state_str != state_filter {
            continue;
        }

        if out.len() >= limit {
            truncated = true;
            break;
        }

        let start_type = if record.masked {
            "masked"
        } else if enabled_units.contains(&svc_name) {
            "enabled"
        } else if record.transient {
            "transient"
        } else if record.meta.has_install_section {
            "disabled"
        } else {
            "static"
        };
        let binary_path = record
            .meta
            .exec_start
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(sanitize_command_line);

        out.push(json!({
            "name": svc_name,
            "display_name": display_name,
            "state": state_str,
            "pid": pid,
            "start_type": start_type,
            "binary_path": binary_path,
        }));
    }

    Ok(json!({
        "ok": true,
        "count": out.len(),
        "truncated": truncated,
        "services": out,
    }))
}

#[cfg(target_os = "linux")]
fn build_linux_socket_inode_pid_map() -> HashMap<u64, u32> {
    let mut map: HashMap<u64, u32> = HashMap::new();
    let Ok(proc_entries) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in proc_entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && let Some(target_str) = target.to_str()
                && let Some(inode) = parse_socket_inode(target_str)
            {
                map.entry(inode)
                    .and_modify(|existing| {
                        if pid < *existing {
                            *existing = pid;
                        }
                    })
                    .or_insert(pid);
            }
        }
    }
    map
}

#[cfg(target_os = "linux")]
fn list_ports_sync(input: &ListPortsInput) -> Result<Value, (&'static str, String)> {
    let limit = input.limit.unwrap_or(200).clamp(1, 1000);
    let proto_filter = input
        .protocol
        .as_deref()
        .map(str::trim)
        .unwrap_or("all")
        .to_ascii_lowercase();

    let mut raw_sockets = Vec::new();
    if proto_filter == "all" || proto_filter == "tcp" {
        if let Ok(text) = std::fs::read_to_string("/proc/net/tcp") {
            raw_sockets.extend(parse_proc_net_table(&text, "tcp", false, true));
        }
        if let Ok(text) = std::fs::read_to_string("/proc/net/tcp6") {
            raw_sockets.extend(parse_proc_net_table(&text, "tcp6", true, true));
        }
    }
    if proto_filter == "all" || proto_filter == "udp" {
        if let Ok(text) = std::fs::read_to_string("/proc/net/udp") {
            raw_sockets.extend(parse_proc_net_table(&text, "udp", false, false));
        }
        if let Ok(text) = std::fs::read_to_string("/proc/net/udp6") {
            raw_sockets.extend(parse_proc_net_table(&text, "udp6", true, false));
        }
    }

    let inode_to_pid = build_linux_socket_inode_pid_map();
    let mut entries: Vec<PortEntry> = raw_sockets
        .into_iter()
        .map(|s| PortEntry {
            protocol: s.protocol,
            addr: s.addr,
            port: s.port,
            pid: inode_to_pid.get(&s.inode).copied().unwrap_or(0),
        })
        .collect();

    if let Some(target_port) = input.port {
        entries.retain(|e| e.port == target_port);
    }
    entries.sort_by_key(|e| (e.port, e.protocol, e.pid));

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let proc_map: HashMap<u32, (String, Option<String>)> = sys
        .processes()
        .iter()
        .map(|(pid, p)| {
            let pid_u32 = pid.as_u32();
            let exe = p
                .exe()
                .map(|e| e.to_string_lossy().into_owned())
                .or_else(|| {
                    std::fs::read_link(format!("/proc/{pid_u32}/exe"))
                        .ok()
                        .map(|p| p.to_string_lossy().into_owned())
                });
            (pid_u32, (p.name().to_string_lossy().into_owned(), exe))
        })
        .collect();

    let truncated = entries.len() > limit;
    let ports: Vec<Value> = entries
        .into_iter()
        .take(limit)
        .map(|e| {
            let (pname, exe) = if e.pid == 0 {
                ("unknown".to_owned(), None)
            } else {
                proc_map.get(&e.pid).cloned().unwrap_or_else(|| {
                    let comm = std::fs::read_to_string(format!("/proc/{}/comm", e.pid))
                        .ok()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "unknown".to_owned());
                    let exe_path = std::fs::read_link(format!("/proc/{}/exe", e.pid))
                        .ok()
                        .map(|p| p.to_string_lossy().into_owned());
                    (comm, exe_path)
                })
            };
            json!({
                "protocol": e.protocol,
                "local_addr": e.addr,
                "port": e.port,
                "pid": e.pid,
                "process_name": pname,
                "exe": exe,
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "count": ports.len(),
        "truncated": truncated,
        "ports": ports,
    }))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn list_services_sync(_input: &ListServicesInput) -> Result<Value, (&'static str, String)> {
    Err((
        "unsupported_platform",
        format!(
            "当前平台 {} 暂不支持原生系统服务枚举（仅支持 Windows 与 Linux）",
            std::env::consts::OS
        ),
    ))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn list_ports_sync(_input: &ListPortsInput) -> Result<Value, (&'static str, String)> {
    Err((
        "unsupported_platform",
        format!(
            "当前平台 {} 暂不支持原生监听端口枚举（仅支持 Windows 与 Linux）",
            std::env::consts::OS
        ),
    ))
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn aligned_buffer_and_bounds_check_prevent_overflow() {
        let buf = alloc_aligned_u64(13);
        assert_eq!(buf.as_ptr().align_offset(std::mem::align_of::<u64>()), 0);
        assert!(buffer_byte_len(&buf) >= 16);

        // 报告的条目数超过缓冲区实际容量时必须截断到安全上限
        assert_eq!(bounded_table_entries(64, 4, 24, 999), 2);
        assert_eq!(bounded_table_entries(2, 4, 24, 1), 0);
    }

    #[test]
    fn parses_linux_proc_net_tcp_and_udp_ipv4() {
        let tcp_sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   111        0 54321 1 0000000000000000 100 0 0 10 0
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10080 1 0000000000000000 100 0 0 10 0
   2: 0100A8C0:9C40 0200A8C0:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 99999 1 0000000000000000 20 4 30 10 -1
";
        let tcp_rows = parse_proc_net_table(tcp_sample, "tcp", false, true);
        assert_eq!(tcp_rows.len(), 2);
        assert_eq!(
            tcp_rows[0],
            ProcNetSocket {
                protocol: "tcp",
                addr: "127.0.0.1".to_owned(),
                port: 5432,
                inode: 54321,
            }
        );
        assert_eq!(
            tcp_rows[1],
            ProcNetSocket {
                protocol: "tcp",
                addr: "0.0.0.0".to_owned(),
                port: 80,
                inode: 10080,
            }
        );

        let udp_sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  10: 0100A8C0:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 77777 2 0000000000000000 0
  11: 00000000:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 88888 2 0000000000000000 0
";
        let udp_rows = parse_proc_net_table(udp_sample, "udp", false, false);
        assert_eq!(udp_rows.len(), 1);
        assert_eq!(udp_rows[0].addr, "192.168.0.1");
        assert_eq!(udp_rows[0].port, 53);
        assert_eq!(udp_rows[0].inode, 77777);
    }

    #[test]
    fn parses_linux_proc_net_tcp6_and_socket_inodes() {
        let tcp6_sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 24680 1 0000000000000000
   1: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 13579 1 0000000000000000
   2: 0000000000000000FFFF00000100007F:0CEA 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   105        0 33060 1 0000000000000000
   3: 000080FE000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000
";
        let rows = parse_proc_net_table(tcp6_sample, "tcp6", true, true);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].addr, "::1");
        assert_eq!(rows[0].port, 8080);
        assert_eq!(rows[0].inode, 24680);

        assert_eq!(rows[1].addr, "::");
        assert_eq!(rows[1].port, 443);

        assert_eq!(rows[2].addr, "::ffff:127.0.0.1");
        assert_eq!(rows[2].port, 3306);

        assert_eq!(rows[3].addr, "fe80::1");
        assert_eq!(rows[3].port, 22);

        assert_eq!(parse_socket_inode("socket:[24680]"), Some(24680));
        assert_eq!(parse_socket_inode("pipe:[12345]"), None);
        assert_eq!(parse_socket_inode("/var/log/syslog"), None);
    }

    #[test]
    fn extracts_systemd_service_from_cgroup_v2_and_v1() {
        assert_eq!(
            extract_systemd_service_from_cgroup("0::/system.slice/nginx.service\n"),
            Some("nginx.service".to_owned())
        );
        assert_eq!(
            extract_systemd_service_from_cgroup(
                "0::/system.slice/system-postgresql.slice/postgresql@16-main.service\n"
            ),
            Some("postgresql@16-main.service".to_owned())
        );
        // 嵌套用户服务应提取最内层具体服务而非外层 user@1000.service
        assert_eq!(
            extract_systemd_service_from_cgroup(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/myapp.service\n"
            ),
            Some("myapp.service".to_owned())
        );
        assert_eq!(
            extract_systemd_service_from_cgroup(
                "12:memory:/system.slice/sshd.service\n1:name=systemd:/system.slice/sshd.service\n"
            ),
            Some("sshd.service".to_owned())
        );
        assert_eq!(
            extract_systemd_service_from_cgroup("0::/init.scope\n"),
            None
        );
    }

    #[test]
    fn parses_systemd_unit_fields_and_proc_stat_ppid() {
        let unit = "\
# comment line
[Unit]
Description=RemoteOps Relay Server
After=network-online.target

[Service]
Type=simple
ExecStart=
ExecStart=/usr/local/bin/remoteops-relay \\
  --listen 0.0.0.0:19443 \\
  --master-key secret123
Restart=always

[Install]
WantedBy=multi-user.target
";
        let meta = parse_systemd_service_unit(unit);
        assert_eq!(meta.description.as_deref(), Some("RemoteOps Relay Server"));
        assert_eq!(
            meta.exec_start.as_deref(),
            Some("/usr/local/bin/remoteops-relay --listen 0.0.0.0:19443 --master-key secret123")
        );
        assert!(meta.has_install_section);

        // 验证配合脱敏后的 binary_path 不暴露密钥
        let sanitized = tool_common::sanitize_command_line(meta.exec_start.as_deref().unwrap());
        assert!(!sanitized.contains("secret123"));
        assert!(sanitized.contains("--master-key ***"));

        // 验证 /proc/<pid>/stat 解析能安全处理含空格与括号的进程名
        let stat = "1024 (my (worker) 1) S 512 512 512 0 -1 4194304 10 0 0 0";
        assert_eq!(parse_proc_stat_ppid(stat), Some(512));

        let mut ppids = std::collections::HashMap::new();
        ppids.insert(512, 1);
        ppids.insert(1024, 512);
        ppids.insert(1025, 512);
        assert_eq!(select_primary_service_pid(&[1024, 512, 1025], &ppids), 512);
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[tokio::test]
    async fn host_summary_services_and_ports_work() {
        let sum = host_summary(HostSummaryInput::default())
            .await
            .expect("host_summary");
        assert_eq!(sum["ok"], true);
        assert!(sum["cpu"]["logical_cores"].as_u64().unwrap_or(0) > 0);
        assert!(sum["memory"]["total_mb"].as_u64().unwrap_or(0) > 0);

        let svcs = list_services(ListServicesInput {
            limit: Some(10),
            ..Default::default()
        })
        .await
        .expect("list_services");
        assert_eq!(svcs["ok"], true);
        #[cfg(windows)]
        assert!(svcs["count"].as_u64().unwrap_or(0) > 0);

        let ports = list_ports(ListPortsInput {
            limit: Some(10),
            ..Default::default()
        })
        .await
        .expect("list_ports");
        assert_eq!(ports["ok"], true);
    }
}
