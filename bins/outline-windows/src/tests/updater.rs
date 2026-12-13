use crate::updater::{
    DownloadRetryConfig, UpdateCheckResult, UpdateInfo, UpdateManager, WEEKLY_CHECK_INTERVAL_SECS,
    download_resumable_to_path, is_periodic_check_due, parse_content_range,
};

fn sample_update() -> UpdateInfo {
    UpdateInfo {
        label: "v26.11.3".to_string(),
        asset_name: "OutlineProxy-v26.11.3-Windows-x86_64.zip".to_string(),
        download_url: "https://example.invalid/win.zip".to_string(),
        checksums_url: Some("https://example.invalid/SHA256SUMS.txt".to_string()),
        notes: "Fixes".to_string(),
        commit: "abcdef12".to_string(),
    }
}

#[test]
fn test_is_periodic_check_due() {
    let base = 1_700_000_000u64;
    let week = WEEKLY_CHECK_INTERVAL_SECS;

    assert!(is_periodic_check_due(None, base, week));
    assert!(is_periodic_check_due(Some(0), base, week));
    assert!(is_periodic_check_due(Some(base + 100), base, week));

    assert!(!is_periodic_check_due(Some(base), base, week));
    assert!(!is_periodic_check_due(Some(base), base + week - 1, week));
    assert!(is_periodic_check_due(Some(base), base + week, week));
    assert!(is_periodic_check_due(Some(base), base + week + 60, week));
}

#[test]
fn test_update_manager_check_transitions() {
    let mgr = UpdateManager::new();
    assert!(!mgr.state().checking);
    assert!(!mgr.state().installing);
    assert_eq!(mgr.state().available, None);

    // Interactive check blocks concurrent check and sets checking status.
    assert!(mgr.begin_check(true));
    assert!(!mgr.begin_check(false));
    assert_eq!(mgr.state().status.as_deref(), Some("проверка обновлений…"));

    let upd = sample_update();
    let st = mgr.finish_check(&Ok(UpdateCheckResult::Available(upd.clone())), false);
    assert!(!st.checking);
    assert_eq!(st.available.as_ref(), Some(&upd));
    assert_eq!(st.status.as_deref(), Some("доступно v26.11.3 — нажмите"));

    // Interactive UpToDate clears available and sets transient status.
    assert!(mgr.begin_check(true));
    let st = mgr.finish_check(&Ok(UpdateCheckResult::UpToDate), true);
    assert_eq!(st.available, None);
    assert_eq!(st.status.as_deref(), Some("актуальная версия"));

    // Background error leaves existing status untouched.
    assert!(mgr.begin_check(false));
    let st = mgr.finish_check(&Err("network error".to_string()), false);
    assert!(!st.checking);
    assert_eq!(st.status.as_deref(), Some("актуальная версия"));

    // Interactive error reports failure.
    assert!(mgr.begin_check(true));
    let st = mgr.finish_check(&Err("network error".to_string()), true);
    assert_eq!(st.status.as_deref(), Some("ошибка проверки"));
}

#[test]
fn test_update_manager_install_lifecycle() {
    let mgr = UpdateManager::new();
    let upd = sample_update();
    assert!(mgr.begin_check(false));
    let st = mgr.finish_check(&Ok(UpdateCheckResult::Available(upd.clone())), false);
    assert_eq!(st.available.as_ref(), Some(&upd));

    // A background refresh can replace a stale cached update with a newer one.
    let mut newer = upd.clone();
    newer.label = "nightly · 9999999".to_string();
    assert!(mgr.begin_check(false));
    let st = mgr.finish_check(&Ok(UpdateCheckResult::Available(newer.clone())), false);
    assert_eq!(st.available.as_ref(), Some(&newer));

    assert!(mgr.begin_install());
    assert!(!mgr.begin_install());
    assert!(!mgr.begin_check(true));
    assert!(mgr.state().installing);

    // Failed install clears cached available state so a stale asset cannot get stuck.
    let st = mgr.finish_install_failed();
    assert!(!st.installing);
    assert_eq!(st.available, None);
    assert_eq!(st.status, None);
    assert!(mgr.begin_check(false));
}

fn spawn_test_server<F>(handler: F) -> (u16, std::thread::JoinHandle<()>)
where
    F: Fn(std::net::TcpStream, usize, &str) + Send + 'static,
{
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let port = listener.local_addr().expect("local addr").port();
    let handle = std::thread::spawn(move || {
        let mut attempt = 0usize;
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            attempt += 1;
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            handler(sock, attempt, &req);
        }
    });
    (port, handle)
}

fn parse_range_header(req: &str) -> Option<usize> {
    for line in req.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("range:")
            && let Some(bytes) = rest.trim().strip_prefix("bytes=")
            && let Some(start) = bytes.split('-').next()
        {
            return start.trim().parse().ok();
        }
    }
    None
}

fn fast_retry_config() -> DownloadRetryConfig {
    DownloadRetryConfig {
        max_consecutive_stalls: 3,
        max_total_attempts: 10,
        progress_retry_delay_ms: 0,
        base_backoff_ms: 0,
        max_backoff_ms: 0,
    }
}

#[test]
fn test_parse_content_range() {
    assert_eq!(parse_content_range("bytes 100-199/500"), Some((100, 199, 500)));
    assert_eq!(parse_content_range("bytes */500"), None);
    assert_eq!(parse_content_range("bytes 100-199/*"), None);
    assert_eq!(parse_content_range("bytes 200-100/500"), None);
    assert_eq!(parse_content_range("bytes 0-500/500"), None);
}

#[test]
fn test_download_resumable_across_premature_eofs() {
    use std::io::Write;
    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let p_clone = payload.clone();
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts_srv = attempts.clone();

    let (port, _srv) = spawn_test_server(move |mut sock, attempt, req| {
        attempts_srv.store(attempt, std::sync::atomic::Ordering::SeqCst);
        let total = p_clone.len();
        match attempt {
            1 => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(hdr.as_bytes());
                let _ = sock.write_all(&p_clone[..80 * 1024]);
            },
            2 => {
                assert_eq!(parse_range_header(req), Some(80 * 1024));
                let start = 80 * 1024;
                let end = 170 * 1024 - 1;
                let hdr = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    end - start + 1
                );
                let _ = sock.write_all(hdr.as_bytes());
                let _ = sock.write_all(&p_clone[start..start + 60 * 1024]);
            },
            _ => {
                assert_eq!(parse_range_header(req), Some(140 * 1024));
                let start = 140 * 1024;
                let hdr = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    total - 1,
                    total - start
                );
                let _ = sock.write_all(hdr.as_bytes());
                let _ = sock.write_all(&p_clone[start..]);
            },
        }
    });

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let temp = tempfile::tempdir().expect("tempdir");
    let out_path = temp.path().join("update.zip");
    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{port}/update.zip");

    let downloaded = rt
        .block_on(download_resumable_to_path(
            &client,
            &url,
            &out_path,
            fast_retry_config(),
            |_, _| {},
        ))
        .expect("resumable download should succeed");

    assert_eq!(downloaded, payload.len() as u64);
    assert_eq!(std::fs::read(&out_path).expect("read out"), payload);
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
}

#[test]
fn test_download_resumable_200_fallback_and_404_and_stall() {
    use std::io::Write;
    let payload: Vec<u8> = (0..(96 * 1024)).map(|i| (i % 199) as u8).collect();
    let p_clone = payload.clone();
    let (port_200, _srv1) = spawn_test_server(move |mut sock, attempt, _req| {
        let total = p_clone.len();
        let hdr =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(hdr.as_bytes());
        if attempt == 1 {
            let _ = sock.write_all(&p_clone[..32 * 1024]);
        } else {
            let _ = sock.write_all(&p_clone);
        }
    });

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let temp = tempfile::tempdir().expect("tempdir");
    let client = reqwest::Client::new();

    let path_200 = temp.path().join("fallback.zip");
    let url_200 = format!("http://127.0.0.1:{port_200}/fallback.zip");
    let got = rt
        .block_on(download_resumable_to_path(
            &client,
            &url_200,
            &path_200,
            fast_retry_config(),
            |_, _| {},
        ))
        .expect("200 fallback should succeed");
    assert_eq!(got, payload.len() as u64);
    assert_eq!(std::fs::read(&path_200).expect("read fallback"), payload);

    // 404 fail-fast without retries
    let reqs_404 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reqs_404_srv = reqs_404.clone();
    let (port_404, _srv2) = spawn_test_server(move |mut sock, attempt, _req| {
        reqs_404_srv.store(attempt, std::sync::atomic::Ordering::SeqCst);
        let _ = sock
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    });
    let path_404 = temp.path().join("missing.zip");
    let err_404 = rt
        .block_on(download_resumable_to_path(
            &client,
            &format!("http://127.0.0.1:{port_404}/missing.zip"),
            &path_404,
            fast_retry_config(),
            |_, _| {},
        ))
        .expect_err("404 must fail");
    assert!(err_404.contains("404"));
    assert_eq!(reqs_404.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 503 stall limit
    let reqs_503 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reqs_503_srv = reqs_503.clone();
    let (port_503, _srv3) = spawn_test_server(move |mut sock, attempt, _req| {
        reqs_503_srv.store(attempt, std::sync::atomic::Ordering::SeqCst);
        let _ = sock.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    });
    let path_503 = temp.path().join("down.zip");
    let err_503 = rt
        .block_on(download_resumable_to_path(
            &client,
            &format!("http://127.0.0.1:{port_503}/down.zip"),
            &path_503,
            fast_retry_config(),
            |_, _| {},
        ))
        .expect_err("503 must stall");
    assert!(err_503.contains("stalled"));
    assert_eq!(reqs_503.load(std::sync::atomic::Ordering::SeqCst), 3);
}
