fn main() {
    let channel = std::env::var("OUTLINE_BUILD_CHANNEL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "nightly".to_string());

    let commit = std::env::var("OUTLINE_BUILD_COMMIT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            std::process::Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .output()
                .ok()
                .filter(|out| out.status.success())
                .and_then(|out| String::from_utf8(out.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "dev".to_string())
        });

    println!("cargo:rustc-env=OUTLINE_BUILD_CHANNEL={channel}");
    println!("cargo:rustc-env=OUTLINE_BUILD_COMMIT={commit}");
    println!("cargo:rerun-if-env-changed=OUTLINE_BUILD_CHANNEL");
    println!("cargo:rerun-if-env-changed=OUTLINE_BUILD_COMMIT");

    tauri_build::build();

    // `tauri-winres` embeds the Common Controls v6 manifest into app binaries
    // only, not Cargo's `--lib` test harness. Without it Windows loads
    // comctl32 v5 and the test executable exits with STATUS_ENTRYPOINT_NOT_FOUND
    // (0xc0000139) before running any test.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        let out_dir = std::path::PathBuf::from(
            std::env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"),
        );
        let manifest_path = out_dir.join("outline-windows-tests.manifest");
        std::fs::write(
            &manifest_path,
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
"#,
        )
        .expect("write Windows test manifest");
        println!("cargo:rustc-link-arg-tests=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-tests=/MANIFESTINPUT:{}", manifest_path.display());
    }
}
