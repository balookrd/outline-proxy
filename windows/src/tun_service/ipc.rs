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
        GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
    };

    use super::super::protocol::{
        MAX_MESSAGE_BYTES, PIPE_NAME, ServiceRequest, ServiceResponse, decode_request_line,
        decode_response_line, encode_message,
    };

    // Restrict Interactive Users to read/write only (no GENERIC_ALL / create-instance rights).
    const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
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

    fn security_attributes() -> Option<(SECURITY_ATTRIBUTES, *mut c_void)> {
        let sddl = wide(PIPE_SDDL);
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

    fn create_pipe_instance() -> io::Result<PipeHandle> {
        let name = wide(PIPE_NAME);
        let (attrs, descriptor) = match security_attributes() {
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
            windows_sys::Win32::Foundation::LocalFree(descriptor);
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
        loop {
            let pipe = match create_pipe_instance() {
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

            let response = match read_line(pipe.0, Some(PIPE_READ_TIMEOUT)) {
                Ok(Some(line)) => match decode_request_line(&line) {
                    Ok(req) => handler(req),
                    Err(err) => ServiceResponse::error(err),
                },
                Ok(None) => ServiceResponse::ok(),
                Err(err) => ServiceResponse::error(format!("read request: {err}")),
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
