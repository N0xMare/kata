//! Canonical [`SourceBundle`] packing from filesystem workflow packs.
//!
//! Discovers every transitively `load()`ed Starlark module and every
//! recursively referenced `subworkflow(pack = ..)` child through the caller's
//! `WorkflowLibrary` roots, then packages them with canonical relative paths
//! (zero host paths) into a self-verifying [`SourceBundle`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use kata_types::bundle::{SourceBundle, validate_bundle_path};
use kata_types::primitives::ContentHash;
use kata_types::workflow::workflow_source_hash;
use kata_types::{KataError, KataResult};

use crate::execution_program::MAX_SUBWORKFLOW_DEPTH;
use crate::library::WorkflowLibrary;

/// Pack a `.star` workflow file and all of its transitive `load()` modules and
/// `subworkflow()` children into a canonical, self-verifying [`SourceBundle`].
pub fn pack_source_bundle_from_file(
    path: &Path,
    loader_roots: &[PathBuf],
    expected_program_hash: Option<ContentHash>,
) -> KataResult<SourceBundle> {
    let source = std::fs::read_to_string(path).map_err(|error| {
        KataError::Validation(format!(
            "failed to read workflow file {}: {error}",
            path.display()
        ))
    })?;
    let entry = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            KataError::Validation(format!(
                "bundle_invalid_path: workflow path {} has no UTF-8 file name",
                path.display()
            ))
        })?;
    pack_source_bundle_from_starlark(entry, &source, loader_roots, expected_program_hash)
}

/// Pack inline Starlark source and all of its transitive `load()` modules and
/// `subworkflow()` children into a canonical, self-verifying [`SourceBundle`].
pub fn pack_source_bundle_from_starlark(
    entry: &str,
    source: &str,
    loader_roots: &[PathBuf],
    expected_program_hash: Option<ContentHash>,
) -> KataResult<SourceBundle> {
    let entry_path = validate_bundle_path(entry)?.to_owned();
    let mut files = BTreeMap::new();
    let mut subworkflows = BTreeMap::new();

    files.insert(entry_path.clone(), source.to_owned());

    let (root_checked, root_loaded) =
        crate::starlark_eval::evaluate_starlark_with_loader_recording_checked(
            source,
            &entry_path,
            loader_roots,
        )?;
    merge_loaded_sources(&mut files, root_loaded)?;

    let mut active_hashes: BTreeSet<[u8; 32]> = BTreeSet::new();
    active_hashes.insert(workflow_source_hash(source.as_bytes()).0);
    let mut visited_packs = BTreeSet::new();
    let library = WorkflowLibrary::new(loader_roots.to_vec());

    collect_subworkflows(
        root_checked.definition(),
        &library,
        loader_roots,
        1,
        &mut active_hashes,
        &mut visited_packs,
        &mut files,
        &mut subworkflows,
    )?;

    SourceBundle::new(entry_path, files, subworkflows, expected_program_hash)
}

fn merge_loaded_sources(
    files: &mut BTreeMap<String, String>,
    loaded: BTreeMap<String, String>,
) -> KataResult<()> {
    for (raw_path, content) in loaded {
        let normalized = validate_bundle_path(&raw_path)?.to_owned();
        if let Some(existing) = files.get(&normalized)
            && existing != &content
        {
            return Err(KataError::Validation(format!(
                "bundle_path_collision: {normalized:?} resolved to conflicting source bytes"
            )));
        }
        files.insert(normalized, content);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_subworkflows(
    definition: &kata_types::workflow::WorkflowDefinition,
    library: &WorkflowLibrary,
    loader_roots: &[PathBuf],
    depth: usize,
    active_hashes: &mut BTreeSet<[u8; 32]>,
    visited_packs: &mut BTreeSet<String>,
    files: &mut BTreeMap<String, String>,
    subworkflows: &mut BTreeMap<String, String>,
) -> KataResult<()> {
    for (stage_id, stage) in &definition.stages {
        let Some(spec) = stage.subworkflow.as_ref() else {
            continue;
        };
        let pack = spec.pack.as_str();
        if depth > MAX_SUBWORKFLOW_DEPTH {
            return Err(KataError::Validation(format!(
                "subworkflow_depth_exceeded: stage \"{}\" invokes subworkflow pack \"{pack}\" at depth {depth} (max {MAX_SUBWORKFLOW_DEPTH})",
                stage_id.0
            )));
        }
        let path = library.resolve(pack).map_err(|error| {
            KataError::Validation(format!(
                "subworkflow_pack_unresolved: stage \"{}\" invokes subworkflow pack \"{pack}\": {error}",
                stage_id.0
            ))
        })?;
        let source = std::fs::read_to_string(&path).map_err(|error| {
            KataError::Validation(format!(
                "subworkflow_pack_unresolved: stage \"{}\" failed to read {}: {error}",
                stage_id.0,
                path.display()
            ))
        })?;
        let hash = workflow_source_hash(source.as_bytes()).0;
        if !active_hashes.insert(hash) {
            return Err(KataError::Validation(format!(
                "subworkflow_cycle: stage \"{}\" invokes subworkflow pack \"{pack}\", which is already on the active chain",
                stage_id.0
            )));
        }

        let target_path = format!("subworkflows/{pack}.star");
        validate_bundle_path(&target_path)?;
        subworkflows.insert(pack.to_owned(), target_path.clone());

        if visited_packs.insert(pack.to_owned()) {
            if let Some(existing) = files.get(&target_path)
                && existing != &source
            {
                active_hashes.remove(&hash);
                return Err(KataError::Validation(format!(
                    "bundle_path_collision: subworkflow target {target_path:?} collided with distinct source bytes"
                )));
            }
            files.insert(target_path.clone(), source.clone());
            let (child_checked, child_loaded) =
                crate::starlark_eval::evaluate_starlark_with_loader_recording_checked(
                    &source,
                    &target_path,
                    loader_roots,
                )?;
            merge_loaded_sources(files, child_loaded)?;
            collect_subworkflows(
                child_checked.definition(),
                library,
                loader_roots,
                depth + 1,
                active_hashes,
                visited_packs,
                files,
                subworkflows,
            )?;
        }
        active_hashes.remove(&hash);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_program::{
        compile_execution_program_from_file_with_facts, compile_source_bundle_with_facts,
    };

    #[test]
    fn pack_and_compile_in_memory_matches_filesystem_program_hash_with_loads_and_subworkflows() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("helpers")).expect("helpers dir");
        std::fs::write(
            dir.path().join("helpers/common.star"),
            "def make_prompt(label):\n    return \"task: \" + label\n",
        )
        .expect("write helper");
        std::fs::write(
            dir.path().join("child.star"),
            "load(\"helpers/common.star\", \"make_prompt\")\n\
             c = stage(id = \"c\", prompt = make_prompt(\"child\"))\n\
             workflow(\"child\", root = [c])\n",
        )
        .expect("write child");
        let root_file = dir.path().join("parent.star");
        std::fs::write(
            &root_file,
            "load(\"helpers/common.star\", \"make_prompt\")\n\
             a = stage(id = \"a\", prompt = make_prompt(\"parent\"))\n\
             b = subworkflow(id = \"b\", pack = \"child\")\n\
             workflow(\"parent\", root = [sequence(a, b)])\n",
        )
        .expect("write parent");

        let roots = vec![dir.path().to_path_buf()];
        let fs_program = compile_execution_program_from_file_with_facts(&root_file, &roots, None)
            .expect("fs compile");
        let bundle =
            pack_source_bundle_from_file(&root_file, &roots, Some(fs_program.program_hash))
                .expect("pack bundle");
        assert!(bundle.files.contains_key("parent.star"));
        assert!(bundle.files.contains_key("helpers/common.star"));
        assert!(bundle.files.contains_key("subworkflows/child.star"));
        assert_eq!(
            bundle.subworkflows.get("child").map(String::as_str),
            Some("subworkflows/child.star")
        );

        // Delete the entire temp directory before compiling the bundle to prove
        // compilation performs zero filesystem reads.
        drop(dir);

        let bundle_program =
            compile_source_bundle_with_facts(&bundle, None).expect("bundle compile");
        assert_eq!(bundle_program.program_hash, fs_program.program_hash);
    }

    #[test]
    fn compile_source_bundle_refuses_expected_program_hash_mismatch_by_name() {
        let mut files = BTreeMap::new();
        files.insert(
            "demo.star".to_owned(),
            "s = stage(id = \"s\", prompt = \"hi\")\nworkflow(\"demo\", root = [s])\n".to_owned(),
        );
        let wrong_hash = ContentHash::new([0xAB; 32]);
        let bundle = SourceBundle::new(
            "demo.star".to_owned(),
            files,
            BTreeMap::new(),
            Some(wrong_hash),
        )
        .expect("bundle");
        let err =
            compile_source_bundle_with_facts(&bundle, None).expect_err("hash mismatch must fail");
        assert!(
            err.to_string().contains("bundle_program_hash_mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn template_fuel_bounds_runaway_loops() {
        let runaway =
            "{% for i in range(10000) %}{% for j in range(100) %}x{% endfor %}{% endfor %}";
        let err = crate::template::render_prompt_with_runtime_context_and_fuel(
            "runaway",
            runaway,
            &BTreeMap::new(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(1_000),
        )
        .expect_err("runaway template must hit fuel limit");
        assert!(
            err.to_string().to_lowercase().contains("fuel"),
            "expected fuel refusal, got: {err}"
        );
    }
}
