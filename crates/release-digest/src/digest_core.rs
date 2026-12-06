//! Deterministic BLAKE3 workspace release digest calculator shared between
//! `build.rs` and unit tests.
//!
//! Every file under the covered roots is sorted by its workspace-relative POSIX
//! path and hashed as `[u64 LE path_len][path_utf8][u64 LE content_len][content]`.
//! Symlinks and non-regular files are refused so the digest always names exact
//! bytes rather than link targets.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Compute the 64-char lowercase hex BLAKE3 release digest for `workspace_root`.
///
/// Covered inputs (ADR 0003 §9):
/// 1. Root `Cargo.toml`
/// 2. `Cargo.lock`
/// 3. `config/youki-pin.toml` and `config/firecracker-pin.toml` (if present)
/// 4. Every workspace member's `Cargo.toml`, optional `build.rs`, and recursive `src/`
/// 5. Vendored `vendor/nanocode-code-mode-engine/{Cargo.toml,build.rs,src}` (if present)
/// 6. Bundled `.star` files under `workflows/{std,kata-factory,examples}` (if present)
pub fn compute_workspace_release_digest(
    workspace_root: &Path,
    emit_cargo_rerun: bool,
) -> Result<String, String> {
    let root_manifest_path = workspace_root.join("Cargo.toml");
    let root_manifest = std::fs::read_to_string(&root_manifest_path)
        .map_err(|err| format!("reading {}: {err}", root_manifest_path.display()))?;
    let members = parse_workspace_members(&root_manifest)?;
    if members.is_empty() {
        return Err("workspace Cargo.toml declared zero [workspace] members".to_owned());
    }

    let mut roots: BTreeSet<String> = BTreeSet::new();
    roots.insert("Cargo.toml".to_owned());
    roots.insert("Cargo.lock".to_owned());
    roots.insert("config/youki-pin.toml".to_owned());
    if workspace_root.join("config/firecracker-pin.toml").exists() {
        roots.insert("config/firecracker-pin.toml".to_owned());
    }

    for member in &members {
        let member_dir = workspace_root.join(member);
        roots.insert(format!("{member}/Cargo.toml"));
        if member_dir.join("build.rs").exists() {
            roots.insert(format!("{member}/build.rs"));
        }
        let src_rel = format!("{member}/src");
        if member_dir.join("src").exists() {
            roots.insert(src_rel);
        }
    }

    let vendor_engine = "vendor/nanocode-code-mode-engine";
    if workspace_root.join(vendor_engine).is_dir() {
        roots.insert(format!("{vendor_engine}/Cargo.toml"));
        if workspace_root.join(vendor_engine).join("build.rs").exists() {
            roots.insert(format!("{vendor_engine}/build.rs"));
        }
        if workspace_root.join(vendor_engine).join("src").exists() {
            roots.insert(format!("{vendor_engine}/src"));
        }
    }

    let mut files = Vec::new();
    for root in &roots {
        let path = workspace_root.join(root);
        if emit_cargo_rerun {
            println!("cargo:rerun-if-changed={}", path.display());
        }
        collect_regular_files(&path, root.clone(), None, &mut files)?;
    }
    for bundled_tier in [
        "workflows/std",
        "workflows/kata-factory",
        "workflows/examples",
    ] {
        let tier_path = workspace_root.join(bundled_tier);
        if tier_path.is_dir() {
            if emit_cargo_rerun {
                println!("cargo:rerun-if-changed={}", tier_path.display());
            }
            collect_regular_files(
                &tier_path,
                bundled_tier.to_owned(),
                Some("star"),
                &mut files,
            )?;
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = blake3::Hasher::new();
    for (relative, path) in &files {
        let contents = std::fs::read(path)
            .map_err(|err| format!("release digest reading {relative}: {err}"))?;
        hasher.update(&(relative.len() as u64).to_le_bytes());
        hasher.update(relative.as_bytes());
        hasher.update(&(contents.len() as u64).to_le_bytes());
        hasher.update(&contents);
    }

    Ok(hasher.finalize().to_hex().to_string())
}

/// Extract quoted member paths from `[workspace] members = [...]` without
/// pulling a TOML crate into build-dependencies.
fn parse_workspace_members(manifest: &str) -> Result<Vec<String>, String> {
    let mut in_workspace = false;
    let mut in_members = false;
    let mut members = Vec::new();

    for raw_line in manifest.lines() {
        // Strip TOML comments outside strings (workspace member paths contain no `#`).
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && !in_members {
            in_workspace = line == "[workspace]";
            continue;
        }
        if !in_workspace {
            continue;
        }
        if !in_members {
            if let Some(rest) = line.strip_prefix("members") {
                let rest = rest.trim_start();
                if let Some(after_eq) = rest.strip_prefix('=') {
                    let after_eq = after_eq.trim_start();
                    if let Some(after_bracket) = after_eq.strip_prefix('[') {
                        in_members = true;
                        if parse_member_tokens(after_bracket, &mut members) {
                            break;
                        }
                    }
                }
            }
        } else if parse_member_tokens(line, &mut members) {
            break;
        }
    }

    if !in_members {
        return Err("failed to locate [workspace] members array in Cargo.toml".to_owned());
    }
    Ok(members)
}

/// Parse double-quoted string literals from a slice of a TOML array; returns
/// `true` once the closing `]` is seen.
fn parse_member_tokens(slice: &str, out: &mut Vec<String>) -> bool {
    let bytes = slice.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b']' => return true,
            b'"' => {
                let start = i + 1;
                i = start;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                }
                if i < bytes.len() {
                    let value = &slice[start..i];
                    if !value.is_empty() {
                        out.push(value.to_owned());
                    }
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    false
}

fn collect_regular_files(
    path: &Path,
    relative: String,
    extension_filter: Option<&str>,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|err| format!("release digest stat {relative}: {err}"))?;
    if metadata.is_file() {
        if let Some(ext) = extension_filter
            && path.extension().and_then(|e| e.to_str()) != Some(ext)
        {
            return Ok(());
        }
        out.push((relative, path.to_path_buf()));
        return Ok(());
    }
    if !metadata.is_dir() {
        return Err(format!(
            "release digest: {relative} is neither a regular file nor a directory (symlinks are refused)"
        ));
    }
    let entries = std::fs::read_dir(path)
        .map_err(|err| format!("release digest listing {relative}: {err}"))?;
    let mut child_entries = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("release digest listing {relative}: {err}"))?;
        let name = entry.file_name().into_string().map_err(|name| {
            format!(
                "release digest: {relative}/{} is not a UTF-8 name",
                name.display()
            )
        })?;
        child_entries.push((name, entry.path()));
    }
    child_entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, child_path) in child_entries {
        collect_regular_files(
            &child_path,
            format!("{relative}/{name}"),
            extension_filter,
            out,
        )?;
    }
    Ok(())
}
