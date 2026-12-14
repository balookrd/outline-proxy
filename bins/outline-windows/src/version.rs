use serde::{Deserialize, Serialize};

/// Version and build metadata of the desktop application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppVersionInfo {
    pub version: String,
    pub commit: String,
    pub channel: String,
    #[serde(alias = "display_string")]
    pub display_string: String,
}

pub struct AppVersion;

impl AppVersion {
    pub const VERSION: &'static str = env!("CARGO_PKG_VERSION");
    pub const COMMIT: &'static str = match option_env!("OUTLINE_BUILD_COMMIT") {
        Some(c) => c,
        None => "dev",
    };
    pub const CHANNEL: &'static str = match option_env!("OUTLINE_BUILD_CHANNEL") {
        Some(ch) => ch,
        None => "nightly",
    };

    /// Returns current application build metadata.
    pub fn current() -> AppVersionInfo {
        let version = Self::VERSION.to_string();
        let commit = Self::COMMIT.to_string();
        let channel = Self::CHANNEL.to_string();
        let display_string = Self::format_display(&channel, &version, &commit);

        AppVersionInfo { version, commit, channel, display_string }
    }

    /// Checks if a remote/published commit matches current commit (prefix matching and dirty handling).
    pub fn same_commit(published: &str, current: &str) -> bool {
        let a = published.trim().to_ascii_lowercase().replace("-dirty", "");
        let b = current.trim().to_ascii_lowercase().replace("-dirty", "");
        if a.len() < 7 || b.len() < 7 {
            return false;
        }
        a.starts_with(&b) || b.starts_with(&a)
    }

    /// Formats version string for UI display.
    /// - Nightly / dev: "nightly · v1.9.2 (971282b6)"
    /// - Official release: "v1.9.2"
    pub fn format_display(channel: &str, version: &str, commit: &str) -> String {
        let clean_version = version.strip_prefix('v').unwrap_or(version).trim();
        let channel = channel.trim();
        let commit = commit.trim();

        if channel == "release"
            && (commit.is_empty() || commit == "1" || commit == clean_version || commit == "dev")
        {
            return format!("v{clean_version}");
        }

        let mut res = String::new();
        if !channel.is_empty() && channel != "release" {
            res.push_str(channel);
            res.push_str(" · ");
        }
        res.push('v');
        res.push_str(clean_version);

        if !commit.is_empty() && commit != "1" && commit != clean_version {
            res.push_str(" (");
            res.push_str(commit);
            res.push(')');
        }

        res
    }
}
