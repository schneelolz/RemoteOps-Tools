use crate::models::InspectProcessesInput;
use serde_json::{Value, json};
#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
#[cfg(windows)]
use std::ptr;
use sysinfo::{ProcessesToUpdate, System};
use tool_common::sanitize_command_line;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
#[cfg(windows)]
use windows_sys::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};

#[cfg(windows)]
const MAX_RM_RETRIES: usize = 4;

pub async fn inspect_processes(
    input: InspectProcessesInput,
) -> Result<Value, (&'static str, String)> {
    tokio::task::spawn_blocking(move || {
        if let Some(locked) = input
            .locked_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return find_locking_processes(locked);
        }
        list_processes_sync(&input)
    })
    .await
    .map_err(|e| ("internal_error", format!("进程诊断线程异常：{e}")))?
}

fn list_processes_sync(input: &InspectProcessesInput) -> Result<Value, (&'static str, String)> {
    let limit = input.limit.unwrap_or(50).clamp(1, 500);
    let name_filter = input
        .name_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let sort_by = input
        .sort_by
        .as_deref()
        .map(str::trim)
        .unwrap_or("memory")
        .to_ascii_lowercase();

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    std::thread::sleep(std::time::Duration::from_millis(150));
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut items: Vec<_> = sys
        .processes()
        .iter()
        .filter_map(|(pid, p)| {
            let pid_u32 = pid.as_u32();
            if let Some(target_pid) = input.pid
                && pid_u32 != target_pid
            {
                return None;
            }
            let name = p.name().to_string_lossy().into_owned();
            if let Some(kw) = &name_filter
                && !name.to_ascii_lowercase().contains(kw)
            {
                return None;
            }
            let raw_cmd = p
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            let cmd = sanitize_command_line(&raw_cmd);
            Some((
                pid_u32,
                p.parent().map(|pp| pp.as_u32()),
                name,
                p.memory(),
                p.cpu_usage(),
                p.start_time(),
                p.exe().map(|e| e.to_string_lossy().into_owned()),
                cmd,
            ))
        })
        .collect();

    match sort_by.as_str() {
        "cpu" => items.sort_by(|a, b| b.4.total_cmp(&a.4)),
        "pid" => items.sort_by_key(|a| a.0),
        _ => items.sort_by_key(|b| std::cmp::Reverse(b.3)),
    }

    let truncated = items.len() > limit;
    let processes: Vec<Value> = items
        .into_iter()
        .take(limit)
        .map(|(pid, ppid, name, mem, cpu, start_time, exe, cmd)| {
            json!({
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "memory_mb": ((mem as f64 / 1_048_576.0) * 100.0).round() / 100.0,
                "cpu_percent": (f64::from(cpu) * 100.0).round() / 100.0,
                "start_time_unix": start_time,
                "exe": exe,
                "cmd": cmd,
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "count": processes.len(),
        "truncated": truncated,
        "processes": processes,
    }))
}

#[cfg(windows)]
fn find_locking_processes(path_str: &str) -> Result<Value, (&'static str, String)> {
    let path = Path::new(path_str);
    if !path.exists() {
        return Err(("not_found", format!("指定文件不存在：{path_str}")));
    }
    if path.is_dir() {
        return Err((
            "invalid_input",
            "Restart Manager 仅支持传入具体文件路径，不支持直接传目录".to_owned(),
        ));
    }

    let wide_path: Vec<u16> = OsStr::new(path_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut session_handle = 0u32;
        let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
        let rc = RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr());
        if rc != ERROR_SUCCESS {
            return Err((
                "win32_error",
                format!("启动 Restart Manager 会话失败：错误码 {rc}"),
            ));
        }

        let res = (|| {
            let resources = [wide_path.as_ptr()];
            let reg_rc = RmRegisterResources(
                session_handle,
                1,
                resources.as_ptr(),
                0,
                ptr::null(),
                0,
                ptr::null(),
            );
            if reg_rc != ERROR_SUCCESS {
                return Err(("win32_error", format!("注册待查文件失败：错误码 {reg_rc}")));
            }

            let mut needed = 0u32;
            let mut count = 0u32;
            let mut reboot_reasons = 0u32;
            let list_rc = RmGetList(
                session_handle,
                &mut needed,
                &mut count,
                ptr::null_mut(),
                &mut reboot_reasons,
            );
            if list_rc != ERROR_SUCCESS && list_rc != ERROR_MORE_DATA {
                return Err((
                    "win32_error",
                    format!("查询文件占用进程失败：错误码 {list_rc}"),
                ));
            }
            if needed == 0 {
                return Ok(json!({
                    "ok": true,
                    "locked_path": path_str,
                    "count": 0,
                    "locking_processes": [],
                }));
            }

            let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();
            let mut fetched = false;
            let mut last_rc = ERROR_MORE_DATA;
            for _ in 0..MAX_RM_RETRIES {
                let alloc_len = (needed as usize).max(1);
                infos = vec![std::mem::zeroed::<RM_PROCESS_INFO>(); alloc_len];
                count = u32::try_from(infos.len()).unwrap_or(u32::MAX);
                last_rc = RmGetList(
                    session_handle,
                    &mut needed,
                    &mut count,
                    infos.as_mut_ptr(),
                    &mut reboot_reasons,
                );
                if last_rc == ERROR_SUCCESS {
                    fetched = true;
                    break;
                }
                if last_rc != ERROR_MORE_DATA {
                    return Err((
                        "win32_error",
                        format!("读取文件占用进程列表失败：错误码 {last_rc}"),
                    ));
                }
            }
            if !fetched {
                return Err((
                    "win32_error",
                    format!("读取文件占用进程列表重试后仍空间不足：错误码 {last_rc}"),
                ));
            }

            let mut sys = System::new();
            sys.refresh_processes(ProcessesToUpdate::All, true);

            let safe_count = (count as usize).min(infos.len());
            let mut locking = Vec::with_capacity(safe_count);
            for info in infos.iter().take(safe_count) {
                let pid = info.Process.dwProcessId;
                let app_name = utf16_slice_to_string(&info.strAppName);
                let svc_short = utf16_slice_to_string(&info.strServiceShortName);
                let exe = sys
                    .process(sysinfo::Pid::from_u32(pid))
                    .and_then(|p| p.exe())
                    .map(|e| e.to_string_lossy().into_owned());
                locking.push(json!({
                    "pid": pid,
                    "app_name": app_name,
                    "service_name": if svc_short.is_empty() { None } else { Some(svc_short) },
                    "exe": exe,
                }));
            }

            Ok(json!({
                "ok": true,
                "locked_path": path_str,
                "count": locking.len(),
                "locking_processes": locking,
            }))
        })();

        RmEndSession(session_handle);
        res
    }
}

#[cfg(windows)]
fn utf16_slice_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

/// 判断 Linux `/proc/<pid>/fd/*` 的符号链接目标是否指向待查文件。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn proc_fd_matches_target(link_target: &Path, target_canonical: &Path, raw_target: &Path) -> bool {
    link_target == target_canonical || link_target == raw_target
}

#[cfg(target_os = "linux")]
fn find_locking_processes(path_str: &str) -> Result<Value, (&'static str, String)> {
    let raw_path = Path::new(path_str);
    if !raw_path.exists() {
        return Err(("not_found", format!("指定文件不存在：{path_str}")));
    }
    if raw_path.is_dir() {
        return Err((
            "invalid_input",
            "locked_path 仅支持传入具体文件路径，不支持直接传目录".to_owned(),
        ));
    }
    let canonical_target =
        std::fs::canonicalize(raw_path).unwrap_or_else(|_| raw_path.to_path_buf());

    let mut matched_pids = std::collections::BTreeSet::new();
    let proc_entries =
        std::fs::read_dir("/proc").map_err(|e| ("io_error", format!("读取 /proc 失败：{e}")))?;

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
            let Ok(link_target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let direct_match = proc_fd_matches_target(&link_target, &canonical_target, raw_path);
            let canonical_match = !direct_match
                && link_target.is_absolute()
                && std::fs::canonicalize(&link_target).is_ok_and(|c| c == canonical_target);
            if direct_match || canonical_match {
                matched_pids.insert(pid);
                break;
            }
        }
    }

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut locking = Vec::with_capacity(matched_pids.len());
    for pid in matched_pids {
        let proc_info = sys.process(sysinfo::Pid::from_u32(pid));
        let app_name = proc_info
            .map(|p| p.name().to_string_lossy().into_owned())
            .or_else(|| {
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "unknown".to_owned());
        let exe = proc_info
            .and_then(|p| p.exe())
            .map(|e| e.to_string_lossy().into_owned())
            .or_else(|| {
                std::fs::read_link(format!("/proc/{pid}/exe"))
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
            });
        let service_name = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|c| crate::sys_info::extract_systemd_service_from_cgroup(&c));
        locking.push(json!({
            "pid": pid,
            "app_name": app_name,
            "service_name": service_name,
            "exe": exe,
        }));
    }

    Ok(json!({
        "ok": true,
        "locked_path": path_str,
        "count": locking.len(),
        "locking_processes": locking,
    }))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn find_locking_processes(_path_str: &str) -> Result<Value, (&'static str, String)> {
    Err((
        "unsupported_platform",
        format!(
            "当前平台 {} 暂不支持原生文件占用进程定位（仅支持 Windows 与 Linux）",
            std::env::consts::OS
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_matching_pids_from_fd_entries<'a>(
        entries: impl IntoIterator<Item = (u32, &'a Path)>,
        target_canonical: &Path,
        raw_target: &Path,
    ) -> Vec<u32> {
        let mut matched = std::collections::BTreeSet::new();
        for (pid, link_target) in entries {
            if proc_fd_matches_target(link_target, target_canonical, raw_target) {
                matched.insert(pid);
            }
        }
        matched.into_iter().collect()
    }

    #[test]
    fn matches_linux_proc_fd_targets_and_deduplicates_pids() {
        let canonical = Path::new("/var/log/app/service.log");
        let raw = Path::new("/opt/app/logs/service.log");
        let entries = [
            (200u32, Path::new("/var/log/app/service.log")),
            (200u32, Path::new("/var/log/app/service.log")),
            (100u32, Path::new("/opt/app/logs/service.log")),
            (300u32, Path::new("/var/log/app/other.log")),
            (400u32, Path::new("socket:[12345]")),
        ];
        let pids = collect_matching_pids_from_fd_entries(entries, canonical, raw);
        assert_eq!(pids, vec![100, 200]);
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[tokio::test]
    async fn inspect_processes_finds_self_and_checks_locked_file() {
        let self_pid = std::process::id();
        let res = inspect_processes(InspectProcessesInput {
            pid: Some(self_pid),
            ..Default::default()
        })
        .await
        .expect("inspect_processes by pid");
        assert_eq!(res["ok"], true);
        assert_eq!(res["count"], 1);

        let mut p = std::env::temp_dir();
        p.push(format!("remoteops_lock_test_{self_pid}.tmp"));
        let _held = std::fs::File::create(&p).expect("create temp file");
        let lock_res = inspect_processes(InspectProcessesInput {
            locked_path: Some(p.to_string_lossy().into_owned()),
            ..Default::default()
        })
        .await
        .expect("find_locking_processes");
        assert_eq!(lock_res["ok"], true);
        drop(_held);
        let _ = std::fs::remove_file(&p);
    }
}
