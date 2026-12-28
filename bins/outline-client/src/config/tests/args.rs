use clap::CommandFactory;

use super::Args;

#[test]
fn help_advertises_only_supported_share_link_carriers() {
    let help = Args::command().render_long_help().to_string();

    for removed in ["type=ws", "type=quic", "|quic"] {
        assert!(!help.contains(removed), "help advertises {removed}");
    }
    for supported in [
        "vless://UUID@HOST:PORT?type=xhttp&",
        "ss://BASE64(method:password)@HOST:PORT?type=xhttp&",
        "owf://<base64url(owf_secret)>@HOST:PORT/BASE_PATH?",
    ] {
        assert!(help.contains(supported), "help omits {supported}");
    }
}
