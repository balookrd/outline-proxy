use crate::version::AppVersion;

#[test]
fn test_display_string_nightly() {
    let display = AppVersion::format_display("nightly", "1.9.2", "971282b6");
    assert_eq!(display, "nightly · v1.9.2 (971282b6)");

    let release_display = AppVersion::format_display("release", "1.9.2", "");
    assert_eq!(release_display, "v1.9.2");
}

#[test]
fn test_same_commit_exact_and_prefix() {
    assert!(AppVersion::same_commit("971282b6", "971282b6"));
    assert!(AppVersion::same_commit("971282b61234567890abcdef1234567890abcdef", "971282b6"));
    assert!(AppVersion::same_commit("971282b6", "971282b61234567890abcdef1234567890abcdef"));
    assert!(!AppVersion::same_commit("971282b6", "12345678"));
    // Short commits (< 7 chars) are not valid
    assert!(!AppVersion::same_commit("123456", "123456"));
    assert!(!AppVersion::same_commit("1", "1"));
    assert!(!AppVersion::same_commit("dev", "dev"));
}

#[test]
fn test_same_commit_dirty_handling() {
    assert!(AppVersion::same_commit("971282b6", "971282b6-dirty"));
    assert!(AppVersion::same_commit("971282b6-dirty", "971282b6"));
    assert!(AppVersion::same_commit(
        "971282b61234567890abcdef1234567890abcdef",
        "971282b6-dirty"
    ));
    assert!(!AppVersion::same_commit("123456-dirty", "123456"));
}

#[test]
fn test_current_version_info() {
    let current = AppVersion::current();
    assert_eq!(current.version, AppVersion::VERSION);
    assert_eq!(current.commit, AppVersion::COMMIT);
    assert_eq!(current.channel, AppVersion::CHANNEL);
    assert_eq!(
        current.display_string,
        AppVersion::format_display(&current.channel, &current.version, &current.commit)
    );
    assert!(!current.version.is_empty());
    assert!(!current.commit.is_empty());
    assert!(!current.channel.is_empty());
    assert!(!current.display_string.is_empty());
}
