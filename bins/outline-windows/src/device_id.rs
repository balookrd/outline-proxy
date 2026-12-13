//! Deterministic, non-portable OWF `device_id` derivation and TOML injection for Windows.
//!
//! Uses `SHA-256("outline-owf-device-id-v1:" || MachineGuid)[0..8]` rendered as
//! 16 lowercase hex characters, avoiding DPAPI and `unsafe` registry calls.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rand::Rng;
use sha2::{Digest, Sha256};

const DOMAIN_PREFIX: &str = "outline-owf-device-id-v1:";

static CACHED_DEVICE_ID: OnceLock<String> = OnceLock::new();

pub fn get_or_create() -> String {
    CACHED_DEVICE_ID.get_or_init(compute_or_load).clone()
}

pub fn derive_from_host_id(raw_host_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PREFIX.as_bytes());
    hasher.update(raw_host_id.as_bytes());
    let digest = hasher.finalize();
    to_hex_lower(&digest[..8])
}

/// Prepends `device_id = "<16hex>"` at the top of `toml` (before the first `[section]`)
/// unless a `device_id = ...` assignment is already present.
pub fn inject_into_toml(toml: &str, device_id: &str) -> String {
    let clean = toml.strip_prefix('\u{feff}').unwrap_or(toml);
    if clean.trim().is_empty() {
        return clean.to_string();
    }
    let normalized = device_id.trim().to_ascii_lowercase();
    if !is_valid_hex16(&normalized) || contains_device_id_assignment(clean) {
        return clean.to_string();
    }
    format!("device_id = \"{normalized}\"\n{clean}")
}

fn contains_device_id_assignment(toml: &str) -> bool {
    for line in toml.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        for key in ["device_id", "\"device_id\"", "'device_id'"] {
            if let Some(rest) = trimmed.strip_prefix(key)
                && rest.trim_start().starts_with('=')
            {
                return true;
            }
        }
    }
    false
}

fn is_valid_hex16(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn to_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn compute_or_load() -> String {
    #[cfg(windows)]
    if let Some(guid) = read_machine_guid() {
        return derive_from_host_id(&guid);
    }

    load_or_create_fallback_file(&default_fallback_path())
}

#[cfg(windows)]
fn read_machine_guid() -> Option<String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let subkey = hklm
        .open_subkey_with_flags("SOFTWARE\\Microsoft\\Cryptography", KEY_READ | KEY_WOW64_64KEY)
        .ok()?;
    let guid: String = subkey.get_value("MachineGuid").ok()?;
    let trimmed = guid.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn default_fallback_path() -> PathBuf {
    crate::ProfileStore::default_storage_path()
        .parent()
        .map(|p| p.join("device_id"))
        .unwrap_or_else(|| PathBuf::from("OutlineProxy").join("device_id"))
}

pub(crate) fn load_or_create_fallback_file(path: &Path) -> String {
    if let Ok(raw) = std::fs::read_to_string(path) {
        let existing = raw.trim().to_ascii_lowercase();
        if is_valid_hex16(&existing) {
            return existing;
        }
    }

    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    let generated = to_hex_lower(&bytes);

    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, format!("{generated}\n"));
    generated
}
