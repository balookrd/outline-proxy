use crate::updater::{
    DownloadRetryConfig, GithubAsset, GithubRelease, UpdateCheckResult, UpdateChecker, UpdateInfo,
    UpdateInstaller, UpdateManager, WEEKLY_CHECK_INTERVAL_SECS, download_resumable_to_path,
    is_newer_version, is_periodic_check_due, parse_checksums, parse_content_range,
    parse_nightly_asset, parse_semver, to_hex,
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

#[test]
fn test_parse_checksums_txt_with_asterisk_and_space() {
    let content = "\
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  OutlineProxy-nightly-971282b6-Windows-x86_64.zip\n\
ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb *OutlineProxy-v1.9.2-Windows-x86_64.zip\n\
";
    let c1 = parse_checksums(content, "OutlineProxy-nightly-971282b6-Windows-x86_64.zip");
    assert_eq!(
        c1.as_deref(),
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );

    let c2 = parse_checksums(content, "OutlineProxy-v1.9.2-Windows-x86_64.zip");
    assert_eq!(
        c2.as_deref(),
        Some("ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb")
    );

    let c3 = parse_checksums(content, "non-existent-file.zip");
    assert_eq!(c3, None);
}

#[test]
fn test_evaluate_nightly_release_asset_name() {
    let valid = "OutlineProxy-nightly-971282b6-Windows-x86_64.zip";
    assert_eq!(parse_nightly_asset(valid).as_deref(), Some("971282b6"));

    let valid_dirty = "OutlineProxy-nightly-971282b6-dirty-Windows-x86_64.zip";
    assert_eq!(parse_nightly_asset(valid_dirty).as_deref(), Some("971282b6-dirty"));

    let invalid1 = "OutlineProxy-v1.9.2-Windows-x86_64.zip";
    assert_eq!(parse_nightly_asset(invalid1), None);

    let invalid2 = "OutlineProxy-nightly-971282b6-Linux-x86_64.tar.gz";
    assert_eq!(parse_nightly_asset(invalid2), None);
}

#[test]
fn test_zip_slip_protection() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let zip_path = temp_dir.path().join("malicious.zip");
    let staging_dir = temp_dir.path().join("staging");

    {
        let file = std::fs::File::create(&zip_path).expect("create zip");
        let mut zip = zip::ZipWriter::new(file);
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("../../evil.txt", options).expect("start file");
        zip.write_all(b"malicious content").expect("write evil file");
        zip.finish().expect("finish zip");
    }

    let result = UpdateInstaller::stage_update(&zip_path, &staging_dir);
    assert!(result.is_err(), "Stage update must reject zip slip paths");
    let err = result.unwrap_err();
    assert!(
        err.to_lowercase().contains("slip")
            || err.to_lowercase().contains("invalid")
            || err.to_lowercase().contains("traversal"),
        "Error should indicate path traversal / zip slip: {err}"
    );

    let evil_target = temp_dir.path().join("evil.txt");
    assert!(!evil_target.exists(), "Evil file must not exist");
}

#[test]
fn test_stage_update_valid_zip() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let zip_path = temp_dir.path().join("good.zip");
    let staging_dir = temp_dir.path().join("staging");

    {
        let file = std::fs::File::create(&zip_path).expect("create zip");
        let mut zip = zip::ZipWriter::new(file);
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("OutlineProxy.exe", options).expect("start file");
        zip.write_all(b"binary content").expect("write file");

        zip.add_directory("subfolder/", options).expect("add dir");
        zip.start_file("subfolder/config.json", options)
            .expect("start nested file");
        zip.write_all(b"{}").expect("write nested file");
        zip.finish().expect("finish zip");
    }

    let res = UpdateInstaller::stage_update(&zip_path, &staging_dir);
    assert!(res.is_ok(), "Expected valid unpack: {:?}", res);
    assert!(staging_dir.join("OutlineProxy.exe").exists());
    assert!(staging_dir.join("subfolder/config.json").exists());
}

#[test]
fn test_semver_and_version_comparison() {
    assert_eq!(parse_semver("1.9.2"), Some((1, 9, 2)));
    assert_eq!(parse_semver("v1.9.2"), Some((1, 9, 2)));
    assert_eq!(parse_semver("v26.11.0"), Some((26, 11, 0)));
    assert_eq!(parse_semver("26.11.0"), Some((26, 11, 0)));
    assert_eq!(parse_semver("windows-v1.10.0"), Some((1, 10, 0)));
    assert_eq!(parse_semver("windows-1.10.0-rc1"), Some((1, 10, 0)));

    assert!(is_newer_version("1.9.3", "1.9.2"));
    assert!(is_newer_version("1.10.0", "1.9.9"));
    assert!(is_newer_version("2.0.0", "1.99.99"));
    assert!(is_newer_version("26.11.0", "1.9.2"));
    assert!(is_newer_version("26.12.0", "26.11.5"));
    assert!(is_newer_version("27.1.0", "26.12.9"));
    assert!(!is_newer_version("26.11.0", "26.11.0"));
    assert!(!is_newer_version("1.9.2", "1.9.2"));
    assert!(!is_newer_version("1.9.1", "1.9.2"));
}

#[test]
fn test_evaluate_release_calver() {
    let release = GithubRelease {
        tag_name: "v26.11.0".to_string(),
        draft: false,
        body: Some("Unified release".to_string()),
        target_commitish: Some("abcdef12".to_string()),
        assets: vec![
            GithubAsset {
                name: "OutlineProxy-v26.11.0-Windows-x86_64.zip".to_string(),
                browser_download_url: "https://example.invalid/win.zip".to_string(),
            },
            GithubAsset {
                name: "SHA256SUMS.txt".to_string(),
                browser_download_url: "https://example.invalid/SHA256SUMS.txt".to_string(),
            },
        ],
    };

    let avail = UpdateChecker::evaluate_release(release, "1.9.2").expect("available");
    assert_eq!(
        avail,
        UpdateCheckResult::Available(UpdateInfo {
            label: "v26.11.0".to_string(),
            asset_name: "OutlineProxy-v26.11.0-Windows-x86_64.zip".to_string(),
            download_url: "https://example.invalid/win.zip".to_string(),
            checksums_url: Some("https://example.invalid/SHA256SUMS.txt".to_string()),
            notes: "Unified release".to_string(),
            commit: "abcdef12".to_string(),
        })
    );

    let same_ver = GithubRelease {
        tag_name: "v26.11.0".to_string(),
        draft: false,
        body: None,
        target_commitish: None,
        assets: vec![],
    };
    assert_eq!(
        UpdateChecker::evaluate_release(same_ver, "26.11.0").expect("up-to-date"),
        UpdateCheckResult::UpToDate
    );
}

#[test]
fn test_to_hex() {
    let bytes = [0xde, 0xad, 0xbe, 0xef];
    assert_eq!(to_hex(&bytes), "deadbeef");
}

#[test]
fn test_build_update_script_removes_legacy_binary() {
    let staging = std::path::PathBuf::from("Temp").join("outline-staging");
    let target_exe = std::path::PathBuf::from("OutlineProxy").join("OutlineProxy.exe");
    let script = UpdateInstaller::build_update_script(&staging, &target_exe, 4242)
        .expect("script generation should succeed");

    let copy_cmd = "copy /Y \"%STAGING_DIR%\\*.*\" \"%TARGET_DIR%\\\" >NUL";
    let cleanup_cmd = "if exist \"%TARGET_DIR%\\outline-ws-rust.exe\" del /F /Q \"%TARGET_DIR%\\outline-ws-rust.exe\" >NUL 2>&1";
    let start_cmd = "start \"\" \"%TARGET_EXE%\"";

    let copy_pos = script.find(copy_cmd).expect("copy fallback present");
    let cleanup_pos = script.find(cleanup_cmd).expect("legacy binary cleanup present");
    let start_pos = script.find(start_cmd).expect("restart command present");

    assert!(copy_pos < cleanup_pos, "cleanup must run after copy");
    assert!(cleanup_pos < start_pos, "cleanup must run before restarting app");
    assert!(script.contains("set TARGET_PID=4242\r\n"));
}

#[test]
fn test_build_update_script_rejects_bare_filename() {
    let staging = std::path::PathBuf::from("Temp").join("outline-staging");
    let err = UpdateInstaller::build_update_script(
        &staging,
        std::path::Path::new("OutlineProxy.exe"),
        4242,
    )
    .expect_err("bare executable filename without parent directory should fail");
    assert!(err.contains("no parent directory"), "unexpected error: {err}");
}
