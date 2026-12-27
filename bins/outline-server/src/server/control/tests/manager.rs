use super::*;
use arc_swap::ArcSwap;
use outline_wire::cluster::ShardId;

use crate::config::{ClusterConfig, ClusterPsk};
use crate::server::tests::sample_config;

/// Builds a `UserManager` whose only registered route surface is the default
/// tcp/udp paths from `sample_config`. Visible to all of `control` (not just
/// `pub(super)`) because `manager.rs` re-exports it for `control::server::tests`
/// to reuse instead of duplicating a second manager builder — a re-export
/// cannot grant wider reach than the item's own visibility allows.
pub(in crate::server::control) fn test_manager() -> UserManager {
    manager_for(sample_config("127.0.0.1:0".parse().unwrap()))
}

pub(in crate::server::control) fn manager_for(config: Config) -> UserManager {
    // Mirror `services::build`: seed the published snapshots from the config's
    // enabled credentials fanned across its endpoints, through the same shared
    // builders the production startup path uses. The old empty-registry
    // shortcut could not exercise the new endpoint-driven routing.
    let enabled: Vec<UserEntry> = config.users.iter().filter(|u| u.is_enabled()).cloned().collect();
    let ss_users =
        build_ss_user_pool(&enabled, config.method).expect("test users build an ss pool");
    let vless_users = build_vless_user_pool(&enabled).expect("test users build a vless pool");
    let owf_users = build_owf_user_pool(&enabled).expect("test users build an owf pool");
    let registry =
        build_route_registry_with_owf(&config.endpoints, &ss_users, &vless_users, &owf_users);
    let routes: RoutesSnapshot = Arc::new(ArcSwap::from_pointee(registry));
    let auth: AuthUsersSnapshot =
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(ss_users.into_boxed_slice()))));
    UserManager::new(&config, routes, auth)
}

fn vless_only_entry() -> UserEntry {
    UserEntry {
        id: "v".into(),
        password: None,
        fwmark: None,
        method: None,
        vless_id: Some("00000000-0000-0000-0000-000000000001".into()),
        owf_secret: None,
        enabled: None,
        aliases: None,
    }
}

#[test]
fn vless_id_credential_is_accepted_without_any_path() {
    // Users are pure credentials now: a `vless_id` with no path is valid on its
    // own. Whether it is reachable depends on whether a vless endpoint is
    // configured — a startup-time concern (`services::build` warns on an
    // endpoint-less pool), not a per-user validation.
    let manager = test_manager();
    assert!(
        manager.validate_new(&vless_only_entry()).is_ok(),
        "a vless_id credential must be accepted without a per-user path"
    );
}

fn ss_entry_with_aliases(pairs: &[(&str, &str)]) -> UserEntry {
    let aliases = pairs
        .iter()
        .map(|(name, cidr)| (name.to_string(), crate::config::OneOrManyCidr::One(cidr.to_string())))
        .collect();
    UserEntry {
        id: "ss".into(),
        password: Some("secret".into()),
        fwmark: None,
        method: None,
        vless_id: None,
        owf_secret: None,
        enabled: None,
        aliases: Some(aliases),
    }
}

#[test]
fn validate_new_accepts_valid_aliases() {
    let manager = test_manager();
    let entry = ss_entry_with_aliases(&[("mobile", "10.0.0.0/8")]);
    assert!(manager.validate_new(&entry).is_ok());
}

#[test]
fn validate_new_rejects_malformed_alias_cidr() {
    // Control-plane parity with startup `config::validation`.
    let manager = test_manager();
    let entry = ss_entry_with_aliases(&[("mobile", "not-a-cidr")]);
    assert!(manager.validate_new(&entry).is_err());
}

#[test]
fn user_view_exposes_aliases() {
    let entry = ss_entry_with_aliases(&[("mobile", "10.0.0.0/8")]);
    let view = UserView::from(&entry);
    let aliases = view.aliases.expect("aliases should be exposed in the view");
    assert_eq!(aliases["mobile"].as_slice(), &["10.0.0.0/8".to_string()][..]);
}

/// With per-user paths gone, one password user is pooled on *every* endpoint of
/// its kind: the manager's published `RouteRegistry` answers on both `/a` and
/// `/b` from the single credential, exactly as the shared startup builder does.
#[test]
fn user_pool_answers_on_every_endpoint_of_its_kind() {
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.endpoints = vec![
        crate::config::EndpointConfig {
            path: "/a".into(),
            kind: crate::config::EndpointKind::XhttpSsTcp,
            padded: false,
            cookie_name: outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned(),
        },
        crate::config::EndpointConfig {
            path: "/b".into(),
            kind: crate::config::EndpointKind::XhttpSsTcp,
            padded: false,
            cookie_name: outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned(),
        },
    ];
    config.users = vec![ss_entry("solo", "p-solo")];

    let mgr = manager_for(config);
    let reg = mgr.routes.load();
    assert_eq!(reg.xhttp_ss["/a"].users.len(), 1, "user missing from /a pool");
    assert_eq!(reg.xhttp_ss["/b"].users.len(), 1, "user missing from /b pool");
}

/// A deployed config: several users, plus sections on both sides of the
/// `[[users]]` run.
const ON_DISK_CONFIG: &str = r#"# Fleet config.
[server]
listen = "0.0.0.0:443"

[[users]]
# The owner's laptop.
id = "alice"
password = "p-alice"

[[users]]
id = "client-a"
password = "p-mac"

[[users]]
id = "client-b"
password = "p-client-b"

[control]
listen = "127.0.0.1:9190"
token = "control-secret"

[tuning]
udp_nat_max_entries = 65536
"#;

fn scratch_config(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "outline-server-control-{}-{}",
        name,
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    std::fs::write(&path, ON_DISK_CONFIG).unwrap();
    path
}

/// A manager whose in-memory registry deliberately holds FEWER users than the
/// file: exactly the divergence a whole-list rewrite turns into data loss.
fn manager_over(path: &std::path::Path, held: Vec<UserEntry>) -> UserManager {
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.config_path = Some(path.to_path_buf());
    config.users = held;
    manager_for(config)
}

fn ss_entry(id: &str, password: &str) -> UserEntry {
    UserEntry {
        id: id.into(),
        password: Some(password.into()),
        fwmark: None,
        method: None,
        vless_id: None,
        owf_secret: None,
        enabled: None,
        aliases: None,
    }
}

fn saved_ids(path: &std::path::Path) -> Vec<String> {
    let text = std::fs::read_to_string(path).expect("config readable");
    let doc: toml_edit::DocumentMut = text.parse().expect("saved config must parse");
    doc.get("users")
        .expect("users key survived")
        .as_array_of_tables()
        .expect("users stayed `[[users]]` tables")
        .iter()
        .map(|t| t["id"].as_str().expect("id").to_owned())
        .collect()
}

/// The data-loss regression. Creating one user must patch that one entry —
/// never re-author the list from the in-memory registry, which would delete
/// every user the runtime happens not to hold.
#[tokio::test]
async fn create_keeps_users_the_runtime_does_not_hold() {
    let path = scratch_config("create");
    let manager = manager_over(&path, vec![ss_entry("alice", "p-alice")]);

    manager.create(ss_entry("cloud3", "p-cloud3")).await.expect("create");

    assert_eq!(
        saved_ids(&path),
        vec!["alice", "client-a", "client-b", "cloud3"],
        "users on disk were destroyed by a create"
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(r#"token = "control-secret""#), "control section lost:\n{text}");
    assert!(text.contains("udp_nat_max_entries = 65536"), "tuning section lost:\n{text}");
    assert!(text.contains("# The owner's laptop."), "in-block comment lost:\n{text}");
    assert!(text.contains(r#"password = "p-mac""#), "another user's secret lost:\n{text}");
}

#[tokio::test]
async fn update_patches_only_the_named_user() {
    let path = scratch_config("update");
    let manager = manager_over(&path, vec![ss_entry("alice", "p-alice")]);

    let patch = UserPatch {
        password: FieldPatch::Set(Some("p-alice-rotated".into())),
        vless_id: FieldPatch::Missing,
        owf_secret: FieldPatch::Missing,
        method: FieldPatch::Missing,
        fwmark: FieldPatch::Missing,
        aliases: FieldPatch::Missing,
        enabled: None,
    };
    manager.update("alice", patch).await.expect("update");

    assert_eq!(saved_ids(&path), vec!["alice", "client-a", "client-b"]);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(r#"password = "p-alice-rotated""#), "rotation not saved:\n{text}");
    assert!(
        text.contains(r#"password = "p-client-b""#),
        "another user's secret lost:\n{text}"
    );
}

#[tokio::test]
async fn delete_removes_only_the_named_user() {
    let path = scratch_config("delete");
    let manager = manager_over(&path, vec![ss_entry("alice", "p-alice")]);

    manager.delete("alice").await.expect("delete");

    assert_eq!(saved_ids(&path), vec!["client-a", "client-b"], "delete hit the wrong entries");
}

#[tokio::test]
async fn block_and_unblock_patch_only_the_named_user() {
    let path = scratch_config("block");
    let manager = manager_over(&path, vec![ss_entry("alice", "p-alice")]);

    manager.set_enabled("alice", false).await.expect("block");
    assert_eq!(saved_ids(&path), vec!["alice", "client-a", "client-b"]);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("enabled = false"), "block not saved:\n{text}");
    assert!(text.contains(r#"password = "p-mac""#), "another user's secret lost:\n{text}");

    manager.set_enabled("alice", true).await.expect("unblock");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("enabled = true"), "unblock not saved:\n{text}");
    assert_eq!(saved_ids(&path), vec!["alice", "client-a", "client-b"]);
}

/// A mutation that cannot be saved must not go live: the API reports the
/// failure, so the data plane and the file have to agree with that answer.
#[tokio::test]
async fn a_failed_write_leaves_the_runtime_untouched() {
    let path = scratch_config("failed-write").with_file_name("config.yaml");
    std::fs::write(&path, ON_DISK_CONFIG).unwrap();
    let manager = manager_over(&path, vec![ss_entry("alice", "p-alice")]);

    // A non-TOML extension is refused by the persist layer.
    manager
        .create(ss_entry("cloud3", "p-cloud3"))
        .await
        .expect_err("unsupported config extension must fail the mutation");

    assert!(manager.get("cloud3").await.is_none(), "rejected user became live anyway");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), ON_DISK_CONFIG, "file was touched");
}

/// The clone-a-user UI needs the server's effective cipher: a user that carries
/// no method of its own runs on it, and without it the UI cannot generate a
/// password (it does not know the cipher). Paths are no longer a per-user
/// concern, so the defaults payload is method-only.
#[test]
fn defaults_expose_effective_method() {
    let manager = test_manager();
    let defaults = manager.defaults();

    assert_eq!(defaults.method, CipherKind::Chacha20IetfPoly1305);
}

/// Serialization is the wire contract for `GET /control/defaults`: the method
/// must be a plain cipher string, matching how `UserView` already serializes.
#[test]
fn server_defaults_serializes_method_as_string() {
    let defaults = ServerDefaults { method: CipherKind::Aes256Gcm };

    let json = serde_json::to_value(&defaults).unwrap();
    assert_eq!(json["method"], "aes-256-gcm");
}

#[test]
fn validate_new_rejects_invalid_vless_uuid() {
    let manager = test_manager();
    let mut entry = vless_only_entry();
    entry.vless_id = Some("not-a-valid-uuid".into());
    assert!(manager.validate_new(&entry).is_err());
}

#[tokio::test]
async fn rebuild_snapshots_rejects_duplicate_vless_uuid() {
    let path = scratch_config("dup-vless").with_file_name("config.toml");
    let initial_toml = r#"
[server]
listen = "127.0.0.1:443"
tls_cert_path = "cert.pem"
tls_key_path = "key.pem"

[[endpoint]]
path = "/vless"
kind = "xhttp_vless"

[[users]]
id = "vless-1"
vless_id = "00000000-0000-0000-0000-000000000001"
"#;
    std::fs::write(&path, initial_toml).unwrap();
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.config_path = Some(path.clone());
    config.endpoints = vec![EndpointConfig {
        path: "/vless".into(),
        kind: crate::config::EndpointKind::XhttpVless,
        padded: false,
        cookie_name: outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned(),
    }];
    config.users = vec![UserEntry {
        id: "vless-1".into(),
        password: None,
        fwmark: None,
        method: None,
        vless_id: Some("00000000-0000-0000-0000-000000000001".into()),
        owf_secret: None,
        enabled: None,
        aliases: None,
    }];
    let manager = manager_for(config);

    let dup_entry = UserEntry {
        id: "vless-2".into(),
        password: None,
        fwmark: None,
        method: None,
        vless_id: Some("00000000-0000-0000-0000-000000000001".into()),
        owf_secret: None,
        enabled: None,
        aliases: None,
    };
    let err = manager
        .create(dup_entry)
        .await
        .expect_err("must reject duplicate vless_id");
    assert!(err.to_string().contains("duplicate vless_id"));
}

#[tokio::test]
async fn clustered_manager_rejects_overlong_user_id() {
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.cluster = Some(ClusterConfig {
        shard: ShardId::new(0).unwrap(),
        psk: ClusterPsk::from_bytes(vec![1u8; 32]),
        mesh_listen: "127.0.0.1:0".parse().unwrap(),
        peers: std::collections::HashMap::new(),
        mesh_relay_budget: std::time::Duration::from_millis(100),
    });
    let manager = manager_for(config);

    let overlong_id = "a".repeat(crate::server::MAX_USER_LEN + 1);
    let entry = UserEntry {
        id: overlong_id,
        password: Some("secret".into()),
        fwmark: None,
        method: None,
        vless_id: None,
        owf_secret: None,
        enabled: None,
        aliases: None,
    };
    let err = manager
        .create(entry)
        .await
        .expect_err("must reject overlong id in cluster");
    assert!(err.to_string().contains("exceeds MAX_USER_LEN"));
}

#[test]
fn user_view_exposes_irreversible_secret_fingerprints() {
    let entry_a = UserEntry {
        id: "alice".into(),
        password: Some("secret-1".into()),
        fwmark: None,
        method: None,
        vless_id: Some("00000000-0000-0000-0000-000000000001".into()),
        owf_secret: None,
        enabled: Some(true),
        aliases: None,
    };
    let mut entry_b = entry_a.clone();
    entry_b.password = Some("secret-2".into());

    let view_a = UserView::from(&entry_a);
    let view_a_again = UserView::from(&entry_a);
    let view_b = UserView::from(&entry_b);

    let pw_fp_a = view_a.password_fp.as_deref().expect("password_fp present");
    let vl_fp_a = view_a.vless_id_fp.as_deref().expect("vless_id_fp present");
    assert_eq!(pw_fp_a.len(), 12);
    assert_eq!(vl_fp_a.len(), 12);
    assert_eq!(view_a.password_fp, view_a_again.password_fp);
    assert_ne!(view_a.password_fp, view_b.password_fp);
    assert_eq!(view_a.vless_id_fp, view_b.vless_id_fp);
    assert!(!pw_fp_a.contains("secret"));
    assert!(!vl_fp_a.contains("00000000"));
}

#[tokio::test]
async fn create_accepts_owf_only_user_and_populates_owf_route() {
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.endpoints.push(crate::config::EndpointConfig {
        path: "/api/v1/sync".into(),
        kind: crate::config::EndpointKind::Owf,
        padded: true,
        cookie_name: outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned(),
    });
    let mgr = manager_for(config);
    assert_eq!(mgr.routes.load().owf["/api/v1/sync"].users.len(), 0);

    let view = mgr
        .create(UserEntry {
            id: "owf-alice".into(),
            password: None,
            fwmark: None,
            method: None,
            vless_id: None,
            owf_secret: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
            enabled: Some(true),
            aliases: None,
        })
        .await
        .expect("OWF-only user should be accepted");
    assert_eq!(view.id, "owf-alice");
    assert_eq!(mgr.routes.load().owf["/api/v1/sync"].users.len(), 1);
    assert_eq!(mgr.routes.load().owf["/api/v1/sync"].users[0].id.as_ref(), "owf-alice");
}

#[tokio::test]
async fn create_rejects_invalid_owf_secret_and_empty_credentials() {
    let mgr = test_manager();
    let err_empty = mgr
        .create(UserEntry {
            id: "nobody".into(),
            password: None,
            fwmark: None,
            method: None,
            vless_id: None,
            owf_secret: None,
            enabled: None,
            aliases: None,
        })
        .await
        .unwrap_err()
        .to_string();
    assert!(err_empty.contains("owf_secret"), "got: {err_empty}");

    let err_bad = mgr
        .create(UserEntry {
            id: "bad-owf".into(),
            password: None,
            fwmark: None,
            method: None,
            vless_id: None,
            owf_secret: Some("not-valid-base64url".into()),
            enabled: None,
            aliases: None,
        })
        .await
        .unwrap_err()
        .to_string();
    assert!(err_bad.contains("invalid owf_secret"), "got: {err_bad}");
}

#[tokio::test]
async fn cannot_remove_or_disable_last_owf_user_when_owf_endpoint_configured() {
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.endpoints = vec![crate::config::EndpointConfig {
        path: "/api/v1/sync".into(),
        kind: crate::config::EndpointKind::Owf,
        padded: true,
        cookie_name: outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned(),
    }];
    config.users = vec![
        UserEntry {
            id: "owf-only".into(),
            password: None,
            fwmark: None,
            method: None,
            vless_id: None,
            owf_secret: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
            enabled: Some(true),
            aliases: None,
        },
        UserEntry {
            id: "ss-only".into(),
            password: Some("ss-pass".into()),
            fwmark: None,
            method: None,
            vless_id: None,
            owf_secret: None,
            enabled: Some(true),
            aliases: None,
        },
    ];
    let mgr = manager_for(config);

    let err_del = mgr
        .delete("owf-only")
        .await
        .expect_err("must refuse deleting last enabled OWF user");
    assert!(err_del.to_string().contains("owf_secret"), "got: {err_del}");

    let err_disable = mgr
        .set_enabled("owf-only", false)
        .await
        .expect_err("must refuse disabling last enabled OWF user");
    assert!(err_disable.to_string().contains("owf_secret"), "got: {err_disable}");

    let err_clear = mgr
        .update(
            "owf-only",
            UserPatch {
                password: FieldPatch::Missing,
                vless_id: FieldPatch::Missing,
                owf_secret: FieldPatch::Set(None),
                method: FieldPatch::Missing,
                fwmark: FieldPatch::Missing,
                aliases: FieldPatch::Missing,
                enabled: None,
            },
        )
        .await
        .expect_err("must refuse clearing owf_secret on last enabled OWF user");
    assert!(err_clear.to_string().contains("owf_secret"), "got: {err_clear}");

    // Rotating owf_secret on the sole OWF user succeeds and updates owf_secret_fp.
    let new_secret = outline_wire::owf::OwfSecret::from_bytes([0xBB; 32]).to_base64url();
    let before_fp = mgr.get("owf-only").await.unwrap().owf_secret_fp.clone();
    let rotated = mgr
        .update(
            "owf-only",
            UserPatch {
                password: FieldPatch::Missing,
                vless_id: FieldPatch::Missing,
                owf_secret: FieldPatch::Set(Some(new_secret)),
                method: FieldPatch::Missing,
                fwmark: FieldPatch::Missing,
                aliases: FieldPatch::Missing,
                enabled: None,
            },
        )
        .await
        .expect("rotating owf_secret succeeds");
    assert!(rotated.has_owf_secret);
    assert_ne!(rotated.owf_secret_fp, before_fp);

    // Removing the non-OWF user remains allowed.
    mgr.delete("ss-only").await.expect("non-OWF user can be removed");
}
