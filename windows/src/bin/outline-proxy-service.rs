#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let result = if args.iter().any(|a| a == "--install-service") {
            outline_windows::tun_service::install_service()
        } else if args.iter().any(|a| a == "--uninstall-service") {
            outline_windows::tun_service::uninstall_service()
        } else {
            outline_windows::tun_service::run_service_dispatcher()
        };
        if let Err(err) = result {
            eprintln!("outline-proxy-service: {err}");
            std::process::exit(1);
        }
        if args
            .iter()
            .any(|a| a == "--install-service" || a == "--uninstall-service")
        {
            println!("outline-proxy-service: ok");
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("outline-proxy-service is supported only on Windows");
        std::process::exit(1);
    }
}
