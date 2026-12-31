use std::time::Duration;

use super::protocol::{ServiceRequest, ServiceResponse};

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::io;
    use std::ptr;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ,
        GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY,
        TOKEN_USER, TokenGroups, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    use super::super::protocol::{
        ADMINISTRATORS_SID, INSTALL_DIR_NAME, MAX_MESSAGE_BYTES, PIPE_NAME, PIPE_USER_SID_FILE,
        SERVICE_BINARY_NAME, ServiceRequest, ServiceResponse, authorize_pipe_client,
        decode_request_line, decode_response_line, encode_message, is_valid_windows_sid,
        pipe_sddl_for_user, verify_server_identity_fields,
    };

    const SE_GROUP_ENABLED: u32 = 0x0000_0004;
    const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;

    const PIPE_READ_TIMEOUT: Duration = Duration::from_secs(5);

    struct PipeHandle(HANDLE);
    // SAFETY: a Win32 HANDLE is an opaque kernel handle value; ownership is
    // exclusive to this wrapper and it is only used from one thread at a time.
    unsafe impl Send for PipeHandle {}

    impl Drop for PipeHandle {
        fn drop(&mut self) {
            // SAFETY: handle is owned by this wrapper and closed exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn write_all(handle: HANDLE, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let mut written = 0u32;
            // SAFETY: bytes points to a valid slice of `bytes.len()` bytes and
            // written points to a local u32; handle is an open pipe handle.
            let ok = unsafe {
                WriteFile(handle, bytes.as_ptr(), bytes.len() as u32, &mut written, ptr::null_mut())
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "pipe write returned 0 bytes",
                ));
            }
            bytes = &bytes[written as usize..];
        }
        Ok(())
    }

    fn read_line(handle: HANDLE, timeout: Option<Duration>) -> io::Result<Option<String>> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let deadline = timeout.map(|t| Instant::now() + t);
        loop {
            if let Some(dl) = deadline {
                loop {
                    if Instant::now() >= dl {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe read timed out"));
                    }
                    let mut available = 0u32;
                    // SAFETY: handle is an open pipe handle; available points to a local u32.
                    let ok = unsafe {
                        PeekNamedPipe(
                            handle,
                            ptr::null_mut(),
                            0,
                            ptr::null_mut(),
                            &mut available,
                            ptr::null_mut(),
                        )
                    };
                    if ok == 0 {
                        let err = io::Error::last_os_error();
                        if buf.is_empty() && err.raw_os_error() == Some(109) {
                            return Ok(None);
                        }
                        return Err(err);
                    }
                    if available > 0 {
                        break;
                    }
                    if Instant::now() >= dl {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe read timed out"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            let mut read = 0u32;
            // SAFETY: chunk is a valid writable buffer of 4096 bytes; read
            // points to a local u32; handle is an open pipe handle.
            let ok = unsafe {
                ReadFile(handle, chunk.as_mut_ptr(), chunk.len() as u32, &mut read, ptr::null_mut())
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if buf.is_empty() && err.raw_os_error() == Some(109) {
                    // ERROR_BROKEN_PIPE: client closed without sending.
                    return Ok(None);
                }
                if buf.is_empty() {
                    return Err(err);
                }
                return Err(err);
            }
            if read == 0 {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            buf.extend_from_slice(&chunk[..read as usize]);
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                buf.truncate(pos);
                return String::from_utf8(buf).map(Some).map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}"))
                });
            }
            if buf.len() > MAX_MESSAGE_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "pipe message too large"));
            }
        }
        String::from_utf8(buf)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}")))
    }

    fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        // SAFETY: Windows API guarantees NUL-terminated UTF-16 string pointer.
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            String::from_utf16_lossy(slice)
        }
    }

    fn token_user_sid(token: HANDLE) -> Result<String, String> {
        let mut needed = 0u32;
        // SAFETY: probe buffer size; token is a valid handle with TOKEN_QUERY.
        unsafe {
            let _ = GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(format!(
                "GetTokenInformation(TokenUser) size failed: {}",
                io::Error::last_os_error()
            ));
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: buf is 8-byte aligned and holds at least `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 8) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation(TokenUser) failed: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: Windows wrote a valid TOKEN_USER header into buf.
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        sid_ptr_to_string(user.User.Sid)
    }

    pub(super) fn current_process_user_sid() -> Result<String, String> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle; token is closed via PipeHandle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(format!(
                "OpenProcessToken(current) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let _guard = PipeHandle(token);
        token_user_sid(token)
    }

    fn sid_ptr_to_string(sid_ptr: windows_sys::Win32::Security::PSID) -> Result<String, String> {
        let mut sid_w: windows_sys::core::PWSTR = ptr::null_mut();
        // SAFETY: caller ensures `sid_ptr` points to a live SID buffer for this call.
        let converted = unsafe { ConvertSidToStringSidW(sid_ptr, &mut sid_w) };
        if converted == 0 || sid_w.is_null() {
            return Err(format!("ConvertSidToStringSidW failed: {}", io::Error::last_os_error()));
        }
        let sid = wide_ptr_to_string(sid_w);
        // SAFETY: sid_w was allocated by ConvertSidToStringSidW.
        unsafe {
            LocalFree(sid_w as *mut c_void);
        }
        Ok(sid)
    }

    fn token_has_enabled_admin_group(token: HANDLE) -> Result<bool, String> {
        let mut needed = 0u32;
        // SAFETY: probe buffer size; token is a valid handle with TOKEN_QUERY.
        unsafe {
            let _ = GetTokenInformation(token, TokenGroups, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(format!(
                "GetTokenInformation(TokenGroups) size failed: {}",
                io::Error::last_os_error()
            ));
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: buf is 8-byte aligned and holds at least `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenGroups,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 8) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation(TokenGroups) failed: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: Windows wrote a valid TOKEN_GROUPS header followed by
        // `GroupCount` SID_AND_ATTRIBUTES entries within `buf`.
        let groups = unsafe {
            let header = &*(buf.as_ptr() as *const TOKEN_GROUPS);
            std::slice::from_raw_parts(header.Groups.as_ptr(), header.GroupCount as usize)
        };
        for entry in groups {
            if (entry.Attributes & SE_GROUP_ENABLED) == 0
                || (entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) != 0
            {
                continue;
            }
            if let Ok(sid) = sid_ptr_to_string(entry.Sid)
                && sid.eq_ignore_ascii_case(ADMINISTRATORS_SID)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn process_identity(pid: u32) -> Result<(String, bool, String), String> {
        // SAFETY: opens target process with minimal query rights; closed via PipeHandle.
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_handle.is_null() {
            return Err(format!("OpenProcess({pid}) failed: {}", io::Error::last_os_error()));
        }
        let _proc_guard = PipeHandle(proc_handle);
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: proc_handle is valid; token is closed via PipeHandle.
        let ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(format!("OpenProcessToken({pid}) failed: {}", io::Error::last_os_error()));
        }
        let _tok_guard = PipeHandle(token);
        let sid = token_user_sid(token)?;
        let is_admin = token_has_enabled_admin_group(token)?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: buf is writable for `len` u16 elements.
        let ok = unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) };
        if ok == 0 {
            return Err(format!(
                "QueryFullProcessImageNameW({pid}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let image = String::from_utf16_lossy(&buf[..len as usize]);
        Ok((sid, is_admin, image))
    }

    fn expected_service_exe_path() -> String {
        let program_files = std::env::var_os("ProgramFiles")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files"));
        program_files
            .join(INSTALL_DIR_NAME)
            .join(SERVICE_BINARY_NAME)
            .to_string_lossy()
            .into_owned()
    }

    fn verify_pipe_server(pipe: HANDLE) -> Result<(), String> {
        let mut server_pid = 0u32;
        // SAFETY: pipe is an open client pipe handle; server_pid is a local u32.
        let ok = unsafe { GetNamedPipeServerProcessId(pipe, &mut server_pid) };
        if ok == 0 {
            return Err(format!(
                "GetNamedPipeServerProcessId failed: {}",
                io::Error::last_os_error()
            ));
        }
        let (sid, _is_admin, image) = process_identity(server_pid)?;
        let expected = expected_service_exe_path();
        verify_server_identity_fields(&sid, &image, &expected)
    }

    fn verify_pipe_client(pipe: HANDLE, allowed_user_sid: Option<&str>) -> Result<(), String> {
        let mut client_pid = 0u32;
        // SAFETY: pipe is a connected server pipe handle; client_pid is a local u32.
        let ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) };
        if ok == 0 {
            return Err(format!(
                "GetNamedPipeClientProcessId failed: {}",
                io::Error::last_os_error()
            ));
        }
        let (sid, is_admin, _image) = process_identity(client_pid)?;
        authorize_pipe_client(&sid, is_admin, allowed_user_sid)
    }

    fn load_allowed_user_sid() -> Option<String> {
        let program_data = std::env::var_os("ProgramData")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
        let path = program_data
            .join(INSTALL_DIR_NAME)
            .join("run")
            .join(PIPE_USER_SID_FILE);
        let content = std::fs::read_to_string(path).ok()?;
        let sid = content.trim();
        is_valid_windows_sid(sid).then(|| sid.to_string())
    }

    fn security_attributes(sddl_str: &str) -> Option<(SECURITY_ATTRIBUTES, *mut c_void)> {
        let sddl = wide(sddl_str);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: sddl is a NUL-terminated UTF-16 string; descriptor receives
        // an allocated security descriptor that we free with LocalFree.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            return None;
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        Some((attrs, descriptor))
    }

    fn create_pipe_instance(allowed_user_sid: Option<&str>) -> io::Result<PipeHandle> {
        let name = wide(PIPE_NAME);
        let sddl = pipe_sddl_for_user(allowed_user_sid);
        let (attrs, descriptor) = match security_attributes(&sddl) {
            Some(v) => v,
            None => {
                return Err(io::Error::last_os_error());
            },
        };
        // SAFETY: name is NUL-terminated; attrs and descriptor are valid for
        // the duration of the call; the returned handle is wrapped in PipeHandle.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                64 * 1024,
                64 * 1024,
                0,
                &attrs,
            )
        };
        // SAFETY: descriptor was allocated by ConvertStringSecurityDescriptor...
        unsafe {
            LocalFree(descriptor);
        }
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(PipeHandle(handle))
    }

    pub(super) fn serve<F>(handler: F) -> !
    where
        F: Fn(ServiceRequest) -> ServiceResponse,
    {
        let allowed_user_sid = load_allowed_user_sid();
        if allowed_user_sid.is_none() {
            tracing::warn!(
                "pipe_user.sid not configured; restricting TUN service pipe to SYSTEM and Administrators"
            );
        }
        loop {
            let pipe = match create_pipe_instance(allowed_user_sid.as_deref()) {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(error = %err, "failed to create service pipe instance");
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                },
            };
            // SAFETY: pipe.0 is a valid pipe instance handle; lpOverlapped is null.
            let connected = unsafe { ConnectNamedPipe(pipe.0, ptr::null_mut()) };
            if connected == 0 {
                let err = io::Error::last_os_error();
                let code = err.raw_os_error();
                if code != Some(ERROR_PIPE_CONNECTED as i32) {
                    tracing::debug!(error = %err, "ConnectNamedPipe failed");
                    continue;
                }
            }

            let response = if let Err(err) = verify_pipe_client(pipe.0, allowed_user_sid.as_deref())
            {
                tracing::warn!(error = %err, "rejected unauthorized TUN service pipe client");
                ServiceResponse::error(err)
            } else {
                match read_line(pipe.0, Some(PIPE_READ_TIMEOUT)) {
                    Ok(Some(line)) => match decode_request_line(&line) {
                        Ok(req) => handler(req),
                        Err(err) => ServiceResponse::error(err),
                    },
                    Ok(None) => ServiceResponse::ok(),
                    Err(err) => ServiceResponse::error(format!("read request: {err}")),
                }
            };
            let encoded = match encode_message(&response) {
                Ok(bytes) => bytes,
                Err(err) => encode_message(&ServiceResponse::error(err))
                    .unwrap_or_else(|_| b"{\"ok\":false}\n".to_vec()),
            };
            if let Err(err) = write_all(pipe.0, &encoded) {
                tracing::debug!(error = %err, "failed to write pipe response");
            }
            // SAFETY: pipe.0 is a valid open pipe handle; flushing before
            // disconnect ensures the client receives the complete response.
            unsafe {
                FlushFileBuffers(pipe.0);
                DisconnectNamedPipe(pipe.0);
            }
        }
    }

    pub(super) fn send(
        request: &ServiceRequest,
        connect_timeout: Duration,
    ) -> Result<ServiceResponse, String> {
        let encoded = encode_message(request)?;
        let deadline = Instant::now() + connect_timeout;
        let name = wide(PIPE_NAME);
        loop {
            // SAFETY: name is NUL-terminated; null security attributes and
            // template handle are allowed for client CreateFileW.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                let pipe = PipeHandle(handle);
                if let Err(err) = verify_pipe_server(pipe.0) {
                    return Err(format!(
                        "refusing to send request to unverified TUN service: {err}"
                    ));
                }
                if let Err(err) = write_all(pipe.0, &encoded) {
                    return Err(format!("write request to TUN service: {err}"));
                }
                let line = match read_line(pipe.0, Some(PIPE_READ_TIMEOUT)) {
                    Ok(Some(line)) => line,
                    Ok(None) => return Err("TUN service closed the pipe without a response".into()),
                    Err(err) => return Err(format!("read response from TUN service: {err}")),
                };
                return decode_response_line(&line);
            }
            let err = io::Error::last_os_error();
            let code = err.raw_os_error();
            let retriable = matches!(
                code,
                Some(c) if c == ERROR_PIPE_BUSY as i32 || c == ERROR_FILE_NOT_FOUND as i32
            );
            if !retriable || Instant::now() >= deadline {
                return Err(format!("TUN service is not available ({}): {err}", PIPE_NAME));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Sends one request to the TUN service and reads one response.
pub fn send_request(
    request: &ServiceRequest,
    connect_timeout: Duration,
) -> Result<ServiceResponse, String> {
    #[cfg(windows)]
    {
        win::send(request, connect_timeout)
    }
    #[cfg(not(windows))]
    {
        let _ = (request, connect_timeout);
        Err("TUN service is supported only on Windows".to_string())
    }
}

/// Runs the blocking named-pipe server loop. Never returns.
#[cfg(windows)]
pub fn serve_pipe<F>(handler: F) -> !
where
    F: Fn(ServiceRequest) -> ServiceResponse,
{
    win::serve(handler)
}

#[cfg(windows)]
pub(super) fn current_process_user_sid() -> Result<String, String> {
    win::current_process_user_sid()
}
