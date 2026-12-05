//! `sandbox install-external-provider` — provision an external provider into
//! this node's by-hash provider store and print the three exports that route
//! the node to it.
//!
//! Shared between `kata-worker` (self-contained remote worker hosts) and the
//! single-host `kata` CLI so there is one single source of truth.

use std::path::Path;

use serde::Serialize;

/// What an install published, in the shape `--format json` emits.
#[derive(Debug, Serialize)]
pub struct ProviderInstallReport {
    /// The provider NAME — `KATA_EXTERNAL_EXECUTION_PROVIDER`.
    pub name: String,
    /// The minted content address — `KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS`.
    pub address: String,
    /// The store root it was published into — `KATA_EXTERNAL_PROVIDER_STORE`.
    pub store_root: String,
    /// The published entry, `<root>/<hex>`.
    pub entry: String,
    /// The executable inside it that kata will spawn.
    pub binary: String,
    /// Regular files in the entry.
    pub files: usize,
    /// Total bytes of regular-file content hashed.
    pub bytes: u64,
    /// The exact three lines that route this node to this provider.
    pub exports: String,
}

/// Provision an external provider directory into the content-addressed store.
///
/// # Errors
///
/// Returns an error if no store root was provided or exported, or if
/// [`crate::ProviderStore::provision`] refuses the source directory or name.
pub fn run_install_external_provider(
    name: &str,
    source: &Path,
    store: Option<&Path>,
) -> anyhow::Result<ProviderInstallReport> {
    let root = match store {
        Some(root) => root.to_path_buf(),
        None => crate::declared_provider_store_root()
            .map_err(|error| {
                anyhow::anyhow!("kata-worker sandbox install-external-provider: {error}")
            })?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "kata-worker sandbox install-external-provider: no store root. Pass \
                     `--store <dir>` or export `{env}=<dir>`. This command will not choose a \
                     location on your behalf: the store root is where this node keeps provider \
                     bytes it will spawn, and a default picked here would be a path kata invented \
                     and an operator never declared.",
                    env = crate::EXTERNAL_PROVIDER_STORE_ENV,
                )
            })?,
    };
    let provisioned = crate::ProviderStore::new(&root)
        .provision(name, source)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(ProviderInstallReport {
        exports: provisioned.operator_exports(&root),
        address: provisioned.address.to_string(),
        name: provisioned.name.clone(),
        store_root: root.display().to_string(),
        entry: provisioned.entry.display().to_string(),
        binary: provisioned.binary.display().to_string(),
        files: provisioned.files,
        bytes: provisioned.bytes,
    })
}

/// Render an install report as operator-facing text.
#[must_use]
pub fn render_provider_install(report: &ProviderInstallReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "--- kata-worker sandbox install-external-provider ---");
    let _ = writeln!(out, "provider   {}", report.name); // kata-spacing: intentional
    let _ = writeln!(out, "address    {}", report.address); // kata-spacing: intentional
    let _ = writeln!(out, "entry      {}", report.entry); // kata-spacing: intentional
    let _ = writeln!(out, "binary     {}", report.binary); // kata-spacing: intentional
    let _ = writeln!(
        out,
        "hashed     {} file(s), {} byte(s)", // kata-spacing: intentional
        report.files, report.bytes
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Route this node to it by exporting all three:");
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", report.exports);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "The address IS the bytes: replacing the provider mints a NEW address, and a node still \
         declaring the old one is REFUSED rather than silently handed the new binary. kata never \
         searches PATH for a provider."
    );
    out
}
