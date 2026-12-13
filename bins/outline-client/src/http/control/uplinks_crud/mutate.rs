//! Mutating handlers (POST/PATCH/DELETE) plus the on-disk config-file
//! mutation primitives they share.

use std::path::Path;
use std::sync::Arc;

use http::{Request, StatusCode};
use hyper::body::Incoming;
use tokio::fs;
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, Value};
use tracing::{info, warn};

use crate::config::validate_uplink_section;
use crate::http::control::config_edit::{json_error_owned, read_json, status_for_mutator_error};
use crate::http::control::server::ControlState;
use crate::http::control::{ControlResponse, json_error, json_response};

use super::payload::{
    CreateBody, DeleteBody, MutationResponse, ReorderBody, UpdateBody, merge_patch_into_table,
    payload_to_section, payload_to_table, table_to_section,
};

// Re-exported (not just imported): the uplinks tests reach this through
// `super::mutate::write_document_atomic`, matching the original `pub(super)
// fn` visibility now that the implementation lives in `config_edit`.
pub(super) use crate::http::control::config_edit::write_document_atomic;

pub(super) async fn handle_create(
    request: Request<Incoming>,
    state: Arc<ControlState>,
) -> ControlResponse {
    let Some(path) = state.config_path.clone() else {
        return json_error(
            StatusCode::CONFLICT,
            "config file path unknown; CRUD endpoints need on-disk config",
        );
    };
    let hot_apply_available = state.apply.is_some();
    let body: CreateBody = match read_json(request, "/control/uplinks").await {
        Ok(v) => v,
        Err(err) => return err,
    };
    let Some(name) = body.uplink.name.clone() else {
        return json_error(StatusCode::BAD_REQUEST, "uplink.name is required");
    };
    if name.trim().is_empty() || body.group.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "group and uplink.name must be non-empty");
    }

    // Validate the payload in isolation before writing.
    let section = match payload_to_section(&body.uplink, Some(&body.group)) {
        Ok(s) => s,
        Err(msg) => return json_error_owned(StatusCode::BAD_REQUEST, msg),
    };
    if let Err(err) = validate_uplink_section(&section, 0) {
        return json_error_owned(StatusCode::BAD_REQUEST, format!("{err:#}"));
    }

    // Global uniqueness: uplink names are unique across all groups.
    let snapshots = state.uplinks.snapshots().await;
    for snap in &snapshots {
        for u in &snap.uplinks {
            if u.name == name {
                return json_error_owned(
                    StatusCode::CONFLICT,
                    format!("uplink \"{name}\" already exists in group \"{}\"", snap.group),
                );
            }
        }
    }

    let _guard = state.config_write_lock.lock().await;
    let result = mutate_config_file(&path, |doc| {
        ensure_group_exists(doc, &body.group)?;
        let arr = get_or_init_outline_uplinks(doc)?;
        if let Some(dup_tbl) = arr
            .iter()
            .enumerate()
            .find(|(idx, t)| effective_table_uplink_name(t, *idx) == name)
            .map(|(_, t)| t)
        {
            let dup_group = dup_tbl.get("group").and_then(|v| v.as_str()).unwrap_or("default");
            return Err(format!(
                "uplink \"{name}\" already exists in group \"{dup_group}\" on disk"
            ));
        }
        let mut tbl = payload_to_table(&body.uplink);
        // Persist the group discriminator alongside the uplink fields.
        tbl.insert("group", Item::Value(Value::from(body.group.as_str())));
        arr.push(tbl);
        Ok(())
    })
    .await;

    match result {
        Ok(()) => {
            info!(group = %body.group, uplink = %name, "uplink created via /control/uplinks");
            json_response(
                StatusCode::ACCEPTED,
                &MutationResponse::staged(body.group, name, "created", hot_apply_available),
            )
        },
        Err((status, msg)) => json_error_owned(status, msg),
    }
}

pub(super) async fn handle_update(
    request: Request<Incoming>,
    state: Arc<ControlState>,
) -> ControlResponse {
    let Some(path) = state.config_path.clone() else {
        return json_error(
            StatusCode::CONFLICT,
            "config file path unknown; CRUD endpoints need on-disk config",
        );
    };
    let hot_apply_available = state.apply.is_some();
    let body: UpdateBody = match read_json(request, "/control/uplinks").await {
        Ok(v) => v,
        Err(err) => return err,
    };
    if body.group.trim().is_empty() || body.name.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "group and name must be non-empty");
    }

    let _guard = state.config_write_lock.lock().await;

    // Read existing and merge, then validate as a full section.
    let raw = match fs::read_to_string(&path).await {
        Ok(s) => s,
        Err(error) => {
            warn!(error = %error, "failed to read config for PATCH");
            return json_error_owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to read config: {error}"),
            );
        },
    };
    let mut doc = match raw.parse::<DocumentMut>() {
        Ok(d) => d,
        Err(error) => {
            return json_error_owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("config is not valid TOML: {error}"),
            );
        },
    };

    if let Err(msg) = ensure_group_exists(&mut doc, &body.group) {
        return json_error_owned(StatusCode::NOT_FOUND, msg);
    }
    let arr = match get_or_init_outline_uplinks(&mut doc) {
        Ok(a) => a,
        Err(e) => return json_error_owned(StatusCode::BAD_REQUEST, e),
    };
    let idx = match find_outline_uplink_index(arr, &body.group, &body.name) {
        Some(i) => i,
        None => {
            return json_error_owned(
                StatusCode::NOT_FOUND,
                format!("uplink \"{}\" not found in group \"{}\"", body.name, body.group),
            );
        },
    };

    let target_tbl = arr.get_mut(idx).expect("index in bounds");
    if target_tbl.get("name").is_none() {
        let inferred = effective_table_uplink_name(target_tbl, idx);
        target_tbl.insert("name", toml_edit::value(inferred));
    }
    merge_patch_into_table(target_tbl, &body.patch);

    // Round-trip validation: parse the target table back as UplinkSection.
    let validated_section = match table_to_section(arr.get(idx).expect("in bounds")) {
        Ok(s) => s,
        Err(msg) => {
            return json_error_owned(
                StatusCode::BAD_REQUEST,
                format!("patched uplink is invalid: {msg}"),
            );
        },
    };
    if let Err(err) = validate_uplink_section(&validated_section, idx) {
        return json_error_owned(StatusCode::BAD_REQUEST, format!("{err:#}"));
    }

    if let Err(error) = write_document_atomic(&path, &doc).await {
        return json_error_owned(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"));
    }

    info!(group = %body.group, uplink = %body.name, "uplink updated via /control/uplinks");
    json_response(
        StatusCode::ACCEPTED,
        &MutationResponse::staged(body.group, body.name, "updated", hot_apply_available),
    )
}

pub(super) async fn handle_delete(
    request: Request<Incoming>,
    state: Arc<ControlState>,
) -> ControlResponse {
    let Some(path) = state.config_path.clone() else {
        return json_error(
            StatusCode::CONFLICT,
            "config file path unknown; CRUD endpoints need on-disk config",
        );
    };
    let hot_apply_available = state.apply.is_some();
    let body: DeleteBody = match read_json(request, "/control/uplinks").await {
        Ok(v) => v,
        Err(err) => return err,
    };

    let _guard = state.config_write_lock.lock().await;
    let group_name = body.group.clone();
    let uplink_name = body.name.clone();
    let result = mutate_config_file(&path, |doc| {
        ensure_group_exists(doc, &group_name)?;
        let arr = get_or_init_outline_uplinks(doc)?;
        let idx = find_outline_uplink_index(arr, &group_name, &uplink_name).ok_or_else(|| {
            format!("uplink \"{uplink_name}\" not found in group \"{group_name}\"")
        })?;
        if count_uplinks_in_group(arr, &group_name) <= 1 {
            return Err(format!(
                "cannot delete last uplink in group \"{group_name}\"; \
                 a group must contain at least one uplink"
            ));
        }
        arr.remove(idx);
        Ok(())
    })
    .await;

    match result {
        Ok(()) => {
            info!(group = %body.group, uplink = %body.name, "uplink deleted via /control/uplinks");
            json_response(
                StatusCode::ACCEPTED,
                &MutationResponse::staged(body.group, body.name, "deleted", hot_apply_available),
            )
        },
        Err((status, msg)) => json_error_owned(status, msg),
    }
}

pub(super) async fn handle_reorder(
    request: Request<Incoming>,
    state: Arc<ControlState>,
) -> ControlResponse {
    let Some(path) = state.config_path.clone() else {
        return json_error(
            StatusCode::CONFLICT,
            "config file path unknown; CRUD endpoints need on-disk config",
        );
    };
    let hot_apply_available = state.apply.is_some();
    let body: ReorderBody = match read_json(request, "/control/uplinks/reorder").await {
        Ok(v) => v,
        Err(err) => return err,
    };
    if body.group.trim().is_empty() || body.name.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "group and name must be non-empty");
    }

    let _guard = state.config_write_lock.lock().await;
    let group_name = body.group.clone();
    let uplink_name = body.name.clone();
    let to = body.to;
    let result = mutate_config_file(&path, |doc| {
        ensure_group_exists(doc, &group_name)?;
        let arr = get_or_init_outline_uplinks(doc)?;
        apply_reorder(arr, &group_name, &uplink_name, to)
    })
    .await;

    match result {
        Ok(()) => {
            info!(group = %body.group, uplink = %body.name, to = body.to, "uplink reordered via /control/uplinks/reorder");
            json_response(
                StatusCode::ACCEPTED,
                &MutationResponse::staged(body.group, body.name, "reordered", hot_apply_available),
            )
        },
        Err((status, msg)) => json_error_owned(status, msg),
    }
}

/// Read → mutate → validate-round-trip → atomic-write. `mutator` edits the
/// in-memory document; return `Err(msg)` to abort with 400/404.
async fn mutate_config_file<F>(path: &Path, mutator: F) -> Result<(), (StatusCode, String)>
where
    F: FnOnce(&mut DocumentMut) -> Result<(), String>,
{
    let raw = fs::read_to_string(path)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to read config: {e}")))?;
    let mut doc = raw.parse::<DocumentMut>().map_err(|e| {
        (StatusCode::INTERNAL_SERVER_ERROR, format!("config is not valid TOML: {e}"))
    })?;

    mutator(&mut doc).map_err(|msg| {
        // Message-level errors map to 400 by default; callers needing a
        // specific status (e.g. 404) can set it via json_error_owned directly
        // before invoking mutate_config_file.
        let status = status_for_mutator_error(&msg);
        (status, msg)
    })?;

    write_document_atomic(path, &doc)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    Ok(())
}

/// Verify that `group` is either the implicit `"default"` group or an explicit `[[uplink_group]]`.
fn ensure_group_exists(doc: &mut DocumentMut, group: &str) -> Result<(), String> {
    if group != "default" && find_group_mut(doc, group).is_none() {
        return Err(format!("uplink_group \"{group}\" not found"));
    }
    Ok(())
}

/// Find `[[uplink_group]]` table where `name == group`.
pub(crate) fn find_group_mut<'a>(doc: &'a mut DocumentMut, group: &str) -> Option<&'a mut Table> {
    let aot = doc.get_mut("uplink_group")?.as_array_of_tables_mut()?;
    aot.iter_mut()
        .find(|tbl| tbl.get("name").and_then(|v| v.as_str()) == Some(group))
}

/// Get or init the canonical `[[outline.uplinks]]` array-of-tables. The
/// loader treats this top-level array as the source of truth: each entry
/// carries a `group = "..."` discriminator that links it to a
/// `[[uplink_group]]` table by name.
pub(super) fn get_or_init_outline_uplinks(
    doc: &mut DocumentMut,
) -> Result<&mut ArrayOfTables, String> {
    if !doc.contains_key("outline") {
        let mut t = Table::new();
        t.set_implicit(true);
        doc.insert("outline", Item::Table(t));
    }
    let outline_tbl = doc
        .get_mut("outline")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| "[outline] must be a table".to_string())?;
    if !outline_tbl.contains_key("uplinks") {
        outline_tbl.insert("uplinks", Item::ArrayOfTables(ArrayOfTables::new()));
    }
    outline_tbl
        .get_mut("uplinks")
        .and_then(Item::as_array_of_tables_mut)
        .ok_or_else(|| "outline.uplinks must be array-of-tables".to_string())
}

fn percent_decode_fragment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) =
                ((bytes[i + 1] as char).to_digit(16), (bytes[i + 2] as char).to_digit(16))
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

pub(super) fn effective_table_uplink_name(t: &Table, idx: usize) -> String {
    if let Some(explicit) = t.get("name").and_then(|v| v.as_str()) {
        return explicit.to_string();
    }
    if let Some(raw_link) = t.get("link").and_then(|v| v.as_str())
        && let Ok(url) = url::Url::parse(raw_link.trim())
        && let Some(frag) = url.fragment()
        && !frag.is_empty()
        && let Some(decoded) = percent_decode_fragment(frag)
        && !decoded.is_empty()
    {
        return decoded;
    }
    format!("uplink-{}", idx + 1)
}

/// Locate an entry inside `[[outline.uplinks]]` matching both `group` and
/// `name`. Uplink names are globally unique, but we also constrain on the
/// group field to keep the API symmetric (delete/patch always supply both).
pub(super) fn find_outline_uplink_index(
    arr: &ArrayOfTables,
    group: &str,
    name: &str,
) -> Option<usize> {
    arr.iter().enumerate().position(|(idx, t)| {
        let tbl_group = t.get("group").and_then(|v| v.as_str()).unwrap_or("default");
        tbl_group == group && effective_table_uplink_name(t, idx) == name
    })
}

pub(super) fn count_uplinks_in_group(arr: &ArrayOfTables, group: &str) -> usize {
    arr.iter()
        .filter(|t| t.get("group").and_then(|v| v.as_str()).unwrap_or("default") == group)
        .count()
}

/// Reorder one uplink within its group. `[[outline.uplinks]]` is a single flat
/// array with entries from every group interleaved (each carries a `group`
/// discriminator), so the move is scoped to the target group's entries: their
/// relative order changes while every other group's entries keep their exact
/// slot in the file.
///
/// Positions are reassigned the same way routes' `apply_reorder` does —
/// toml_edit renders an array-of-tables sorted by each table's stored
/// `position` (its source slot), NOT by Vec order, so moving tables in the Vec
/// without touching positions is a silent no-op on disk and in any content
/// hash. We capture just this group's position slots and reassign them in the
/// new order, leaving other groups' slots untouched.
pub(super) fn apply_reorder(
    arr: &mut ArrayOfTables,
    group: &str,
    name: &str,
    to: usize,
) -> Result<(), String> {
    // Global (array) indices of this group's entries, in array order.
    let group_idx: Vec<usize> = arr
        .iter()
        .enumerate()
        .filter(|(_, t)| t.get("group").and_then(|v| v.as_str()).unwrap_or("default") == group)
        .map(|(i, _)| i)
        .collect();
    let n = group_idx.len();
    if n == 0 {
        return Err(format!("uplink_group \"{group}\" has no uplinks on disk"));
    }
    if to >= n {
        return Err(format!(
            "reorder target {to} out of range for group \"{group}\" ({n} uplink(s))"
        ));
    }
    let src_global = find_outline_uplink_index(arr, group, name)
        .ok_or_else(|| format!("uplink \"{name}\" not found in group \"{group}\""))?;
    let from = group_idx
        .iter()
        .position(|&i| i == src_global)
        .expect("src_global came from this group's own index list");
    if from == to {
        return Ok(()); // no-op move
    }

    // Capture the group's rendering slots (sorted source positions) to reassign
    // in the new order. A never-written table has no position and is skipped —
    // encode then falls back to running-position append for it.
    let mut slots: Vec<_> = group_idx
        .iter()
        .filter_map(|&i| arr.get(i).and_then(|t| t.position()))
        .collect();
    slots.sort_unstable();

    // Clone the group's tables out, reorder within the group, reassign slots.
    let mut group_tables: Vec<Table> = group_idx
        .iter()
        .map(|&i| arr.get(i).expect("valid group index").clone())
        .collect();
    let moved = group_tables.remove(from);
    group_tables.insert(to, moved);
    for (k, t) in group_tables.iter_mut().enumerate() {
        set_nested_positions(t, slots.get(k).copied());
    }

    // Rebuild the flat array: non-group entries keep their table (and position)
    // verbatim; the group's global slots receive the reordered tables in turn.
    let mut reordered = group_tables.into_iter();
    let mut rebuilt = ArrayOfTables::new();
    for (i, t) in arr.iter().enumerate() {
        if group_idx.contains(&i) {
            rebuilt.push(reordered.next().expect("one reordered table per group slot"));
        } else {
            rebuilt.push(t.clone());
        }
    }
    *arr = rebuilt;
    Ok(())
}

fn set_nested_positions(tbl: &mut Table, pos: Option<isize>) {
    tbl.set_position(pos);
    for (_, item) in tbl.iter_mut() {
        match item {
            Item::Table(sub) => set_nested_positions(sub, pos),
            Item::ArrayOfTables(sub_arr) => {
                for sub in sub_arr.iter_mut() {
                    set_nested_positions(sub, pos);
                }
            },
            _ => {},
        }
    }
}
