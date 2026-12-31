//! Windows service registration (`OutlineProxyTun`), payload sync into
//! `%ProgramFiles%\OutlineProxy\` and the SCM `ServiceMain` entrypoint.

use std::ffi::c_void;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    RegisterServiceCtrlHandlerExW, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
};

use super::engine::{EnginePaths, ServiceEngine, harden_acl};
use super::ipc::serve_pipe;
use super::protocol::{
    CLIENT_BINARY_NAME, INSTALL_DIR_NAME, PIPE_USER_SID_FILE, SERVICE_BINARY_NAME,
    SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME, WINTUN_DLL_NAME, is_valid_windows_sid,
    payload_files,
};

const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;

#[cfg(test)]
#[path = "tests/install.rs"]
mod tests;

struct ScHandle(windows_sys::Win32::System::Services::SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: handle is owned by this wrapper and closed exactly once.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

pub fn install_dir() -> PathBuf {
    let program_files = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    program_files.join(INSTALL_DIR_NAME)
}

pub fn install_service() -> Result<(), String> {
    let source_dir = std::env::current_exe()
        .map_err(|e| format!("cannot resolve current executable: {e}"))?
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "current executable has no parent directory".to_string())?;

    let allowed_user_sid = parse_allow_user_sid_arg(std::env::args().skip(1))?;

    let target_dir = install_dir();
    std::fs::create_dir_all(&target_dir)
        .map_err(|e| format!("create {}: {e}", target_dir.display()))?;

    // Open the service manager first so a permission error is reported before
    // copying files around.
    let manager = wide("");
    // SAFETY: null machine/database selects the local SCM; wide("") is unused
    // for the null pointer path. Desired access is explicit and least-privileged
    // enough to create/update the service.
    let scm = unsafe {
        OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)
    };
    let _ = manager;
    if scm.is_null() {
        return Err(format!(
            "OpenSCManagerW failed (administrator rights required): {}",
            last_error()
        ));
    }
    let scm = ScHandle(scm);

    // Copy the source into an admin-only directory before stopping any service.
    // Verify the exact staged bytes that will be installed after the stop.
    let staging = tempfile::Builder::new()
        .prefix(".tun-install-")
        .tempdir_in(&target_dir)
        .map_err(|err| format!("create TUN payload staging directory: {err}"))?;
    harden_acl(staging.path(), true)?;
    for name in payload_files() {
        let src = source_dir.join(name);
        let dst = target_dir.join(name);
        let staged = staging.path().join(name);
        let expected = match name {
            CLIENT_BINARY_NAME => Some(option_env!("OUTLINE_TUN_CLIENT_SHA256")),
            WINTUN_DLL_NAME => Some(option_env!("OUTLINE_TUN_WINTUN_SHA256")),
            _ => None,
        };
        if same_path(&src, &dst) {
            if let Some(expected) = expected {
                verify_payload_file(&src, expected)?;
            }
            continue;
        }
        stage_payload(&src, &staged)?;
        if let Some(expected) = expected {
            verify_payload_file(&staged, expected)?;
        }
    }

    let name = wide(SERVICE_NAME);
    let display = wide(SERVICE_DISPLAY_NAME);
    let description = wide(SERVICE_DESCRIPTION);
    let bin_path = format!("\"{}\"", target_dir.join(SERVICE_BINARY_NAME).display());
    let bin_path_w = wide(&bin_path);

    let mut existing = false;
    // SAFETY: name is a NUL-terminated UTF-16 string; scm is a valid handle.
    let mut service = unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_ALL_ACCESS) };
    let service_handle = if service.is_null() {
        // SAFETY: all pointers are valid NUL-terminated UTF-16 strings or null;
        // LocalSystem account is requested with null password.
        service = unsafe {
            CreateServiceW(
                scm.0,
                name.as_ptr(),
                display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_path_w.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        };
        if service.is_null() {
            let err = last_error();
            if err.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) {
                existing = true;
                // SAFETY: same valid names/handles as above.
                unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_ALL_ACCESS) }
            } else {
                return Err(format!("CreateServiceW failed: {err}"));
            }
        } else {
            service
        }
    } else {
        existing = true;
        service
    };
    if service_handle.is_null() {
        return Err(format!("OpenServiceW after exists failed: {}", last_error()));
    }
    let service = ScHandle(service_handle);

    if existing {
        stop_service_handle(service.0)?;
        // SAFETY: service handle is valid and bin_path_w is NUL-terminated.
        let ok = unsafe {
            ChangeServiceConfigW(
                service.0,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START as SERVICE_START_TYPE,
                SERVICE_ERROR_NORMAL,
                bin_path_w.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                display.as_ptr(),
            )
        };
        if ok == 0 {
            return Err(format!("ChangeServiceConfigW failed: {}", last_error()));
        }
    }

    // Replace the verified payload only after the previous service stops.
    for name in payload_files() {
        let staged = staging.path().join(name);
        let dst = target_dir.join(name);
        if staged.exists() {
            replace_with_retries(&staged, &dst)?;
        }
    }

    // Best-effort service description.
    let desc = SERVICE_DESCRIPTIONW {
        lpDescription: description.as_ptr() as *mut u16,
    };
    // SAFETY: service handle is valid; description points to a live UTF-16
    // buffer for the duration of the call.
    unsafe {
        let _ = ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            &desc as *const _ as *const c_void,
        );
    }

    // Persist authorized pipe client SID only after SCM access and payload copy
    // succeed, and before starting the service so it loads the updated value.
    if let Some(ref sid) = allowed_user_sid {
        persist_allowed_user_sid(sid)?;
    } else if let Ok(sid) = super::ipc::current_process_user_sid()
        && is_valid_windows_sid(&sid)
    {
        // Only write fallback SID when no prior pipe_user.sid exists so manual
        // elevated reinstalls preserve the originally authorized GUI user.
        let run_dir = EnginePaths::production().run_dir;
        std::fs::create_dir_all(&run_dir)
            .map_err(|e| format!("create run dir {}: {e}", run_dir.display()))?;
        harden_acl(&run_dir, true)?;
        let sid_path = run_dir.join(PIPE_USER_SID_FILE);
        if !sid_path.exists() {
            persist_allowed_user_sid(&sid)?;
        } else {
            harden_acl(&sid_path, false)?;
        }
    }

    // SAFETY: service handle is valid; zero arguments and null arg vector are
    // allowed for StartServiceW.
    let started = unsafe { StartServiceW(service.0, 0, ptr::null()) };
    if started == 0 {
        let err = last_error();
        if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING) {
            return Err(format!("StartServiceW failed: {err}"));
        }
    }
    wait_service_state(service.0, SERVICE_RUNNING, Duration::from_secs(10))?;
    let _ = service;
    let _ = scm;
    Ok(())
}

/// Locates the sibling `outline-proxy-service.exe` and runs
/// `--install-service` through UAC (`ShellExecuteExW` with `runas`), waiting
/// for the elevated process to exit. A user-cancelled UAC is reported as a
/// clear error instead of a generic OS error.
pub fn install_service_elevated() -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, INFINITE, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe =
        std::env::current_exe().map_err(|e| format!("cannot resolve current executable: {e}"))?;
    let service_exe = exe
        .parent()
        .map(|p| p.join(SERVICE_BINARY_NAME))
        .ok_or_else(|| "current executable has no parent directory".to_string())?;
    if !service_exe.is_file() {
        return Err(format!(
            "{} is missing next to the GUI executable; update/reinstall the app",
            service_exe.display()
        ));
    }

    let verb: Vec<u16> = std::ffi::OsStr::new("runas")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = service_exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut arg_str = "--install-service".to_string();
    if let Ok(sid) = super::ipc::current_process_user_sid()
        && is_valid_windows_sid(&sid)
    {
        arg_str.push_str(" --allow-user-sid ");
        arg_str.push_str(&sid);
    }
    let params: Vec<u16> = std::ffi::OsStr::new(&arg_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: SHELLEXECUTEINFOW is a plain C struct that is valid when zeroed.
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = SW_HIDE;

    // SAFETY: all pointers refer to live NUL-terminated UTF-16 buffers and
    // SHELLEXECUTEINFOW is initialized with the required cbSize.
    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        let err = last_error();
        if err.raw_os_error() == Some(1223) {
            return Err("Установка TUN-службы отменена пользователем (UAC)".to_string());
        }
        return Err(format!("failed to start elevated installer: {err}"));
    }
    if sei.hProcess.is_null() {
        return Err("elevated installer did not return a process handle".to_string());
    }
    let process = sei.hProcess;
    // SAFETY: process handle has SYNCHRONIZE from ShellExecuteEx; wait until
    // the elevated installer exits, then read its exit code and close the
    // handle exactly once.
    let (wait_res, exit_code) = unsafe {
        let wait_res = WaitForSingleObject(process, INFINITE);
        let mut code = 1u32;
        GetExitCodeProcess(process, &mut code);
        CloseHandle(process);
        (wait_res, code)
    };
    if wait_res != 0 {
        return Err(format!("waiting for elevated installer failed: {}", last_error()));
    }
    if exit_code != 0 {
        return Err(format!(
            "TUN service installation failed (exit code {exit_code}); see logs or run outline-proxy-service.exe --install-service as administrator"
        ));
    }
    Ok(())
}

pub fn uninstall_service() -> Result<(), String> {
    // SAFETY: null machine/database selects the local SCM.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(format!(
            "OpenSCManagerW failed (administrator rights required): {}",
            last_error()
        ));
    }
    let scm = ScHandle(scm);
    let name = wide(SERVICE_NAME);
    // SAFETY: name is NUL-terminated UTF-16; scm is valid.
    let service = unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_ALL_ACCESS) };
    if service.is_null() {
        let err = last_error();
        if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(());
        }
        return Err(format!("OpenServiceW failed: {err}"));
    }
    let service = ScHandle(service);
    stop_service_handle(service.0)?;
    // SAFETY: service handle is valid.
    let ok = unsafe { DeleteService(service.0) };
    if ok == 0 {
        return Err(format!("DeleteService failed: {}", last_error()));
    }
    Ok(())
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

fn parse_allow_user_sid_arg<I>(mut args: I) -> Result<Option<String>, String>
where
    I: Iterator<Item = String>,
{
    while let Some(arg) = args.next() {
        if arg == "--allow-user-sid" {
            let sid = args
                .next()
                .ok_or_else(|| "--allow-user-sid requires a value".to_string())?;
            let trimmed = sid.trim();
            if !is_valid_windows_sid(trimmed) {
                return Err(format!("invalid --allow-user-sid value: {trimmed}"));
            }
            return Ok(Some(trimmed.to_string()));
        }
        if let Some(rest) = arg.strip_prefix("--allow-user-sid=") {
            let trimmed = rest.trim();
            if !is_valid_windows_sid(trimmed) {
                return Err(format!("invalid --allow-user-sid value: {trimmed}"));
            }
            return Ok(Some(trimmed.to_string()));
        }
    }
    Ok(None)
}

fn persist_allowed_user_sid(sid: &str) -> Result<(), String> {
    if !is_valid_windows_sid(sid) {
        return Err(format!("invalid --allow-user-sid value: {sid}"));
    }
    let run_dir = EnginePaths::production().run_dir;
    std::fs::create_dir_all(&run_dir)
        .map_err(|e| format!("create run dir {}: {e}", run_dir.display()))?;
    harden_acl(&run_dir, true)?;
    let path = run_dir.join(PIPE_USER_SID_FILE);
    let tmp = run_dir.join(format!("{PIPE_USER_SID_FILE}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<(), String> {
        let mut f =
            std::fs::File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        std::io::Write::write_all(&mut f, sid.as_bytes())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        drop(f);
        harden_acl(&tmp, false)?;
        atomic_replace_file(&tmp, &path)?;
        harden_acl(&path, false)
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

fn atomic_replace_file(src_tmp: &Path, dst: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let src_w: Vec<u16> = src_tmp.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: both paths are NUL-terminated UTF-16 buffers that outlive the call.
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(format!(
            "MoveFileExW({} -> {}): {}",
            src_tmp.display(),
            dst.display(),
            last_error()
        ));
    }
    Ok(())
}

fn stage_payload(src: &Path, staged: &Path) -> Result<(), String> {
    let copy = || -> std::io::Result<()> {
        let mut source = std::fs::File::open(src)?;
        let meta = source.metadata()?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(std::io::Error::other("payload is invalid or empty"));
        }
        let mut dest = std::fs::File::create_new(staged)?;
        std::io::copy(&mut source, &mut dest)?;
        dest.sync_all()
    };
    copy().map_err(|err| format!("stage {}: {err}", src.display()))
}

fn verify_payload_file(path: &Path, expected: Option<&str>) -> Result<(), String> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("open staged payload {}: {err}", path.display()))?;
    verify_payload(file, expected).map_err(|err| format!("{}: {err}", path.display()))
}

fn verify_payload(mut input: impl Read, expected: Option<&str>) -> Result<(), String> {
    let expected = expected.ok_or_else(|| {
        "missing embedded payload SHA-256; build the Windows package with package-windows.sh"
            .to_string()
    })?;
    let mut digest = Sha256::new();
    let mut buf = [0; 8192];
    loop {
        let len = input.read(&mut buf).map_err(|err| format!("read payload: {err}"))?;
        if len == 0 {
            break;
        }
        digest.update(&buf[..len]);
    }
    let mut actual = String::with_capacity(64);
    for byte in digest.finalize() {
        use std::fmt::Write;
        let _ = write!(&mut actual, "{byte:02x}");
    }
    if actual == expected {
        Ok(())
    } else {
        Err("payload SHA-256 does not match the package".into())
    }
}

fn replace_with_retries(src: &Path, dst: &Path) -> Result<(), String> {
    for _ in 0..9 {
        if atomic_replace_file(src, dst).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    atomic_replace_file(src, dst)
}

fn stop_service_handle(
    service: windows_sys::Win32::System::Services::SC_HANDLE,
) -> Result<(), String> {
    // SAFETY: service handle is valid; SERVICE_STATUS is a plain C struct.
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: service is a valid service handle and status points to a live
    // SERVICE_STATUS struct.
    let ok = unsafe { ControlService(service, SERVICE_CONTROL_STOP, &mut status) };
    if ok == 0 {
        let err = last_error();
        // 1062 ERROR_SERVICE_NOT_ACTIVE: already stopped.
        if err.raw_os_error() != Some(1062) {
            return Err(format!("ControlService(STOP) failed: {err}"));
        }
        return Ok(());
    }
    wait_service_state(service, SERVICE_STOPPED, Duration::from_secs(10))?;
    Ok(())
}

fn wait_service_state(
    service: windows_sys::Win32::System::Services::SC_HANDLE,
    desired: u32,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: SERVICE_STATUS_PROCESS is a plain C struct valid when zeroed.
        let mut buf: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut needed = 0u32;
        // SAFETY: buf is sized for SERVICE_STATUS_PROCESS and needed points to
        // a local u32; service handle is valid.
        let ok = unsafe {
            QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                &mut buf as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(format!("QueryServiceStatusEx failed: {}", last_error()));
        }
        if buf.dwCurrentState == desired {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "service did not reach state {desired} within {}s (current {})",
                timeout.as_secs(),
                buf.dwCurrentState
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOP_REQUESTED.store(true, Ordering::SeqCst);
        },
        _ => {},
    }
    0
}

fn set_status(handle: SERVICE_STATUS_HANDLE, state: u32, controls: u32, wait_hint: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    // SAFETY: handle comes from RegisterServiceCtrlHandlerExW.
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    // Reset before registering the control handler so an early STOP/SHUTDOWN is not lost.
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    let name = wide(SERVICE_NAME);
    // SAFETY: name is a NUL-terminated UTF-16 string and the handler has the
    // required extern "system" signature.
    let status_handle = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_ctrl_handler), ptr::null())
    };
    if status_handle.is_null() {
        return;
    }
    set_status(status_handle, SERVICE_START_PENDING, 0, 3000);

    let paths = EnginePaths::production();
    if std::fs::create_dir_all(&paths.run_dir).is_err() {
        set_status(status_handle, SERVICE_STOPPED, 0, 0);
        return;
    }
    if let Err(err) = harden_acl(&paths.run_dir, true) {
        // Fail closed: never serve a privileged pipe when its authorization
        // file could still be writable by a non-admin user.
        let _ = std::fs::write(
            paths.run_dir.join("service-error.log"),
            format!("refusing to start: harden run dir failed: {err}"),
        );
        set_status(status_handle, SERVICE_STOPPED, 0, 0);
        return;
    }
    let sid_path = paths.run_dir.join(PIPE_USER_SID_FILE);
    if sid_path.exists()
        && let Err(err) = harden_acl(&sid_path, false)
    {
        let _ = std::fs::write(
            paths.run_dir.join("service-error.log"),
            format!("refusing to start: harden pipe_user.sid failed: {err}"),
        );
        set_status(status_handle, SERVICE_STOPPED, 0, 0);
        return;
    }
    let engine = ServiceEngine::new(paths);
    let pipe_engine = Arc::clone(&engine);
    std::thread::spawn(move || {
        serve_pipe(move |request| pipe_engine.handle_request(request));
    });
    let idle_engine = Arc::clone(&engine);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(500));
            idle_engine.check_idle();
        }
    });

    set_status(status_handle, SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0);
    while !STOP_REQUESTED.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
    set_status(status_handle, SERVICE_STOP_PENDING, 0, 3000);
    let _ = engine.stop();
    set_status(status_handle, SERVICE_STOPPED, 0, 0);
}

/// Connects the process to the Windows Service Control Manager. Blocks until
/// the service is stopped or the dispatcher reports an error.
pub fn run_service_dispatcher() -> Result<(), String> {
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: table is a valid array terminated by a null entry; name is a
    // NUL-terminated mutable UTF-16 buffer that outlives the call.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let err = last_error();
        return Err(format!("StartServiceCtrlDispatcherW failed (run through Windows SCM): {err}"));
    }
    Ok(())
}
