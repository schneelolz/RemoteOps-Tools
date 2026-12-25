use crate::models::{HostSummaryInput, ListPortsInput, ListServicesInput};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::ffi::OsString;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStringExt;
use std::ptr;
use sysinfo::{Disks, Networks, ProcessesToUpdate, System};
use tool_common::sanitize_command_line;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_QUERY_CONFIG, SERVICE_RUNNING, SERVICE_STATE_ALL,
    SERVICE_STOPPED, SERVICE_WIN32,
};

const MAX_WIN32_RETRIES: usize = 4;

/// 分配至少 `byte_len` 字节且满足 8 字节对齐的缓冲区，消除 `Vec<u8>` 强转结构体的对齐 UB。
fn alloc_aligned_u64(byte_len: usize) -> Vec<u64> {
    let words = byte_len.div_ceil(std::mem::size_of::<u64>()).max(1);
    vec![0u64; words]
}

fn buffer_byte_len(buf: &[u64]) -> usize {
    std::mem::size_of_val(buf)
}

/// 在调用 `slice::from_raw_parts` 前校验缓冲区字节长度，返回可安全读取的条目数上限。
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

struct PortEntry {
    protocol: &'static str,
    addr: String,
    port: u16,
    pid: u32,
}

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

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_buffer_and_bounds_check_prevent_overflow() {
        let buf = alloc_aligned_u64(13);
        assert_eq!(buf.as_ptr().align_offset(std::mem::align_of::<u64>()), 0);
        assert!(buffer_byte_len(&buf) >= 16);

        // 报告的条目数超过缓冲区实际容量时必须截断到安全上限
        assert_eq!(bounded_table_entries(64, 4, 24, 999), 2);
        assert_eq!(bounded_table_entries(2, 4, 24, 1), 0);
    }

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
