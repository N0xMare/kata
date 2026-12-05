//! Build-axis and host-axis containment posture reporting shared by
//! `kata-worker execution-provider { list, inspect, certify }` (and the legacy
//! `kata` CLI until retired).

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use kata_types::sandbox::{ExecBackend, ExecProviderPosture};
use serde::Serialize;

use crate::sandbox_posture::ContainmentPosture;

fn all_backends() -> impl Iterator<Item = ExecBackend> {
    ExecBackend::all()
}

/// One row of `execution-provider list`: what the BUILD ships for a backend.
#[derive(Debug, Serialize)]
pub struct ProviderRow {
    pub exec: &'static str,
    pub posture: &'static str,
    pub summary: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
}

/// What the one certification measured, or why it refused.
#[derive(Debug, Serialize)]
pub struct CertificationReport {
    pub verdict: &'static str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub measured: BTreeMap<&'static str, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
}

/// `execution-provider list` / `inspect` / `certify` payload.
#[derive(Debug, Serialize)]
pub struct ProviderReport {
    pub summary_kind: &'static str,
    pub providers: Vec<ProviderRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_containment: Option<ContainmentPosture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspected: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certification: Option<CertificationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
}

fn row(backend: &ExecBackend) -> ProviderRow {
    let (posture, summary) = match backend.provider_posture() {
        ExecProviderPosture::CertifiedContainment => (
            "certified_containment",
            "a containment runtime is compiled into this build and confines the action",
        ),
        ExecProviderPosture::Unconfined => (
            "unconfined",
            "a runtime is compiled in and provides NO containment — the action runs with full \
             ambient host authority. An honest declarable posture, never a silent downgrade.",
        ),
        ExecProviderPosture::UnsupportedInThisBuild => (
            "unsupported_in_this_build",
            "no runtime for this backend is compiled into this build; declaring it is a \
             load-time refusal",
        ),
    };
    ProviderRow {
        exec: backend.authored_spelling(),
        posture,
        summary,
        unsupported_reason: backend.unsupported_in_this_build_reason(),
    }
}

fn backend_by_spelling(spelling: &str) -> Result<ExecBackend> {
    match all_backends().find(|b| b.authored_spelling() == spelling) {
        Some(backend) => Ok(backend),
        None => bail!(
            "unknown execution provider {spelling:?}; this build knows: {}",
            all_backends()
                .map(|b| ExecBackend::authored_spelling(&b))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn certification_report() -> CertificationReport {
    match crate::oci_runtime::certified_oci_route() {
        Ok(cert) => {
            let measured = BTreeMap::from([
                ("store_path", cert.store_path.display().to_string()),
                ("sha256", cert.sha256.clone()),
                ("version", format!("{:?}", cert.version)),
                ("spec_version", format!("{:?}", cert.spec_version)),
                ("libseccomp_version", cert.libseccomp_version.clone()),
                ("apparmor_profile_loaded", cert.profile.label().to_string()),
                (
                    "apparmor_profile_sha256",
                    cert.installed_profile_sha256.clone(),
                ),
                (
                    "userns_restriction",
                    cert.userns_restriction.label().to_string(),
                ),
                (
                    "delegated_cgroup_parent",
                    cert.delegation
                        .usable_parent
                        .as_ref()
                        .map_or_else(|| "none".to_string(), |p| p.display().to_string()),
                ),
                ("functional_probe_id", cert.functional_probe_id.clone()),
            ]);
            CertificationReport {
                verdict: "certified",
                measured,
                refusal: None,
            }
        }
        Err(refusal) => CertificationReport {
            verdict: refusal.token(),
            measured: BTreeMap::new(),
            refusal: Some(refusal.to_string()),
        },
    }
}

fn certify_verdict(
    backend: &ExecBackend,
    certification: Option<&CertificationReport>,
) -> Option<String> {
    match backend.provider_posture() {
        ExecProviderPosture::Unconfined => None,
        ExecProviderPosture::UnsupportedInThisBuild => backend.unsupported_in_this_build_reason(),
        ExecProviderPosture::CertifiedContainment => {
            let refused = certification.and_then(|c| c.refusal.as_ref().map(|r| (c.verdict, r)));
            refused.map(|(token, refusal)| {
                format!(
                    "the `{spelling}` containment backend is NOT certified from this process \
                     ({token}): {refusal}",
                    spelling = backend.authored_spelling(),
                )
            })
        }
    }
}

/// Build the `execution-provider list` report.
#[must_use]
pub fn list_report() -> ProviderReport {
    ProviderReport {
        summary_kind: "execution_provider_list",
        providers: all_backends().map(|b| row(&b)).collect(),
        host_containment: None,
        inspected: None,
        certification: None,
        certified: None,
        refusal: None,
    }
}

/// Build the `execution-provider inspect <provider>` report.
///
/// # Errors
///
/// Refuses unknown backend spellings.
pub fn inspect_report(provider: &str) -> Result<ProviderReport> {
    let backend = backend_by_spelling(provider)?;
    Ok(ProviderReport {
        summary_kind: "execution_provider_inspect",
        providers: vec![row(&backend)],
        host_containment: Some(crate::sandbox_posture::observe()),
        inspected: Some(backend.authored_spelling()),
        certification: None,
        certified: None,
        refusal: None,
    })
}

/// Build the `execution-provider certify <provider>` report and optional refusal.
///
/// # Errors
///
/// Refuses unknown backend spellings.
pub fn certify_report(provider: &str) -> Result<(ProviderReport, Option<String>)> {
    let backend = backend_by_spelling(provider)?;
    let host = crate::sandbox_posture::observe();
    let certification = matches!(
        backend.provider_posture(),
        ExecProviderPosture::CertifiedContainment
    )
    .then(certification_report);
    let refusal = certify_verdict(&backend, certification.as_ref());
    Ok((
        ProviderReport {
            summary_kind: "execution_provider_certify",
            providers: vec![row(&backend)],
            host_containment: Some(host),
            inspected: Some(backend.authored_spelling()),
            certification,
            certified: Some(refusal.is_none()),
            refusal: refusal.clone(),
        },
        refusal,
    ))
}

/// Render a [`ProviderReport`] in human-readable form.
#[must_use]
pub fn render_report(report: &ProviderReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();

    let _ = writeln!(
        out,
        "kata-worker {}",
        report.summary_kind.replacen('_', "-", 1).replace('_', " ")
    );
    let _ = writeln!(out, "\nthis BUILD ships:");
    for provider in &report.providers {
        let _ = writeln!(out, "  [{}] {}", provider.posture, provider.exec);
        let _ = writeln!(out, "      {}", provider.summary);
        if let Some(reason) = provider.unsupported_reason.as_ref() {
            let _ = writeln!(out, "      refusal: {reason}");
        }
    }

    if let Some(host) = report.host_containment.as_ref() {
        let _ = writeln!(
            out,
            "\nthis HOST delivers (measured now): {}",
            host.overall().label()
        );
        for fact in host.facts() {
            let _ = writeln!(out, "  [{}] {}", fact.state.label(), fact.name);
            let _ = writeln!(out, "      {}", fact.evidence);
            for (key, value) in &fact.details {
                let _ = writeln!(out, "        {key}: {value}");
            }
        }

        let _ = writeln!(
            out,
            "\nissuance mediation: {}",
            host.issuance_mediation.label()
        );
        let _ = writeln!(out, "      {}", host.issuance_mediation.evidence());
        let _ = writeln!(out, "stop capability: {}", host.stop_capability.label());
        let _ = writeln!(out, "      {}", host.stop_capability.evidence());

        let _ = writeln!(out, "\nenvironment levers:");
        for switch in &host.kill_switches {
            let _ = writeln!(
                out,
                "  {} = {}",
                switch.env,
                if switch.set {
                    format!("SET ({}) — {}", switch.direction.label(), switch.effect)
                } else {
                    format!("unset ({})", switch.default_posture)
                }
            );
        }

        let _ = writeln!(
            out,
            "\nKNOWN CONTAINMENT LIMITS of this build ({}) — true on every host, \
             no operator action clears them:",
            host.known_limits.len()
        );
        for limit in host.known_limits {
            let _ = writeln!(out, "  - {} [{}]", limit.id, limit.owner);
            let _ = writeln!(out, "      {}", limit.statement);
            let _ = writeln!(out, "      basis: {}", limit.basis);
        }
    }

    if let Some(cert) = report.certification.as_ref() {
        let _ = writeln!(
            out,
            "\nthe one certification (functional probe included): {}",
            cert.verdict
        );
        for (key, value) in &cert.measured {
            let _ = writeln!(out, "    {key}: {value}");
        }
        if let Some(refusal) = cert.refusal.as_ref() {
            let _ = writeln!(out, "    {refusal}");
        }
    }

    if let Some(certified) = report.certified {
        let _ = writeln!(
            out,
            "\nverdict: {} for backend \"{}\"",
            if certified { "CERTIFIED" } else { "REFUSED" },
            report.inspected.unwrap_or("?")
        );
        if let Some(refusal) = report.refusal.as_ref() {
            let _ = writeln!(out, "  {refusal}");
        }
    }
    out
}
