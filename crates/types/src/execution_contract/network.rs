//! The network posture a capsule declares and its egress allowlist.

use serde::{Deserialize, Deserializer, Serialize};
use smol_str::SmolStr;

use std::collections::BTreeSet;

use crate::{KataError, KataResult};

/// WHAT the capsule's container may reach over the network — a DECLARED
/// posture, so a bundle planner can refuse rather than silently grant.
///
/// `Egress` runs under the worker-owned allowlisting `CONNECT` proxy: two
/// `createContainer` hooks raise the guest's `lo` and hand the guest-side
/// listener fd to the worker over `SCM_RIGHTS`, and the worker's
/// `EgressProxy` accepts on that inherited socket.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapsuleNetwork {
    /// The container gets its own empty network namespace — no interfaces but a
    /// loopback the runtime itself must bring up. The default.
    #[default]
    Offline,
    /// A declared egress allowlist: the exact `host:port` authorities the
    /// stage's traffic may reach through the worker's proxy. Refused EMPTY —
    /// `capsule_egress_allowlist_empty` — because `Offline` is the spelling for
    /// "no egress".
    Egress {
        /// Sorted; every entry already validated by [`EgressAuthority::new`].
        allowlist: BTreeSet<EgressAuthority>,
    },
}

/// What a capsule's network IS, in the words every operator face states it in:
/// `kata check`'s per-stage preflight, the execution record `kata run show` and
/// `GET /executions/{id}` serve, and the `check`/`observe` operation contract.
///
/// [`Self::of`] reads the capsule's OWN [`CapsuleNetwork`] — the allowlist the
/// worker's `CONNECT` proxy enforces. It never re-derives an allowlist, so a
/// posture cannot name an authority the capsule does not carry, nor omit one
/// it does. An agent capsule's network is exactly what its stage authored: the
/// harness's model calls leave from the process hosting the worker, so the
/// capsule opens no vendor endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "posture", rename_all = "snake_case", deny_unknown_fields)]
pub enum CapsuleNetworkPosture {
    /// No egress at all: the container's own empty network namespace.
    Offline,
    /// The stage authored `net = "host"`: the node's `egress_allow`.
    Egress {
        /// The exact `host:port` authorities, sorted as the capsule holds them.
        allowlist: Vec<String>,
    },
}

impl CapsuleNetworkPosture {
    /// Label `network` — a capsule's own declared network.
    #[must_use]
    pub fn of(network: &CapsuleNetwork) -> Self {
        let CapsuleNetwork::Egress { allowlist } = network else {
            return Self::Offline;
        };
        Self::Egress {
            allowlist: allowlist
                .iter()
                .map(|authority| format!("{}:{}", authority.host(), authority.port()))
                .collect(),
        }
    }

    /// The posture's wire label: `offline` or `egress`.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Egress { .. } => "egress",
        }
    }

    /// The exact authorities the capsule may reach — empty for [`Self::Offline`].
    #[must_use]
    pub fn allowlist(&self) -> &[String] {
        match self {
            Self::Offline => &[],
            Self::Egress { allowlist } => allowlist,
        }
    }

    /// One line for a text face: the label, then the authorities.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Offline => self.label().to_owned(),
            Self::Egress { allowlist } => format!("{} ({})", self.label(), allowlist.join(", ")),
        }
    }
}

/// One exact `host:port` authority an [`CapsuleNetwork::Egress`] allowlist may
/// name — the SAME rule `kata_worker::egress_proxy::EgressAllowlist::exact`
/// applies, moved here so the capsule field and the proxy's matching share ONE
/// rule rather than two spellings of it.
///
/// # What an entry is, and what it is not
///
/// An authority is an EXACT `host:port` pair — no wildcard, no scheme, no path.
/// It trusts the NAME as resolved at connect time, not an address: the
/// resolution caveat lives on `EgressAllowlist`'s docs where the resolve
/// actually happens.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct EgressAuthority {
    host: SmolStr,
    port: u16,
}

impl EgressAuthority {
    /// Construct one exact authority, applying the allowlist rule.
    ///
    /// # Refused set
    ///
    /// An empty host; a host carrying `*` or `?` (a pattern, refused rather
    /// than matched literally); a host over 253 bytes; a host that is not a
    /// hostname or an IP literal — CHARSET-CHECKED: every label must be
    /// non-empty ASCII alphanumeric-or-`-`, must not begin or end with `-`, and
    /// the whole host must not begin or end with `.`; an IPv6 literal must be
    /// bracketed (`[::1]`), the only spelling a `CONNECT` target can carry; and
    /// port 0 — `pick one for me` to `bind`, unconnectable to `connect`.
    ///
    /// The charset check enumerates what is PERMITTED rather than screening
    /// what is forbidden, so a new smuggling character is refused by default.
    /// Hosts are stored lowercase: DNS names are case-insensitive, and an
    /// allowlist that compared case would refuse the same host a client
    /// spelled differently.
    ///
    /// # Errors
    /// [`KataError::Validation`] naming which clause refused.
    pub fn new(host: impl AsRef<str>, port: u16) -> KataResult<Self> {
        let host = host.as_ref();
        let refuse = |reason: String| {
            Err(KataError::Validation(format!(
                "egress authority refused: {reason}"
            )))
        };
        if host.is_empty() {
            return refuse("the host is EMPTY".to_owned());
        }
        if host.contains(['*', '?']) {
            return refuse(format!(
                "{host}:{port} looks like a PATTERN, and an authority is an exact host:port pair. Refusing rather than treating the metacharacter as a literal hostname character, which would silently allow nothing while reading as a wildcard"
            ));
        }
        if let Err(why) = check_egress_host_charset(host) {
            return refuse(format!(
                "{host}:{port} is not a hostname or an IP literal: {why}. The permitted charset is enumerated rather than a list of forbidden metacharacters, because a screen a new smuggling character is absent from admits it"
            ));
        }
        if port == 0 {
            return refuse(format!(
                "{host}:0 names port 0, which is `pick one for me` to `bind` and unconnectable to `connect`"
            ));
        }
        Ok(Self {
            host: SmolStr::new(host.to_ascii_lowercase()),
            port,
        })
    }

    /// Parse one `host:port` SPELLING into an authority — the rule the one
    /// declaration surface, `[node] egress_allow`, is read through at config
    /// load and at boot.
    ///
    /// The split is the LAST `:` (`rsplit_once`), so a bracketed IPv6 literal
    /// survives (`[::1]:443`), and an unbracketed one fails inside
    /// [`Self::new`]'s charset check rather than being host-split into
    /// something the proxy would match differently.
    ///
    /// # Errors
    /// [`KataError::Validation`] when the spelling has no `:` at all, when the
    /// port does not parse as a `u16`, or whatever [`Self::new`] refuses.
    pub fn from_authority_str(spelling: &str) -> KataResult<Self> {
        let (host, port) = spelling.rsplit_once(':').ok_or_else(|| {
            KataError::Validation(format!("`{spelling}` is not a `host:port` spelling"))
        })?;
        let port = port.parse::<u16>().map_err(|error| {
            KataError::Validation(format!("`{spelling}`: the port is not a u16: {error}"))
        })?;
        Self::new(host, port)
    }

    /// The normalized (lowercase) host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

/// The hostname/IP-literal charset for [`EgressAuthority::new`].
fn check_egress_host_charset(host: &str) -> Result<(), String> {
    /// RFC 1035's limit on a domain name's presentation form.
    const MAX_HOST_BYTES: usize = 253;

    if host.len() > MAX_HOST_BYTES {
        return Err(format!(
            "it is {} bytes, past the {MAX_HOST_BYTES}-byte limit on a domain name",
            host.len()
        ));
    }
    if let Some(inner) = host.strip_prefix('[') {
        let Some(inner) = inner.strip_suffix(']') else {
            return Err("it opens a `[` it does not close".to_owned());
        };
        return inner
            .parse::<std::net::Ipv6Addr>()
            .map(|_| ())
            .map_err(|_| "the bracketed form must hold an IPv6 literal".to_owned());
    }
    if host.contains(':') {
        return Err(
            "it carries a `:`. An IPv6 literal must be BRACKETED, because that is the only spelling a CONNECT target can carry — an unbracketed one would be split into host:port by the request parser, so the two surfaces would disagree about what was allowed"
                .to_owned(),
        );
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err("it begins or ends with `.`, so one of its labels is empty".to_owned());
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err("it carries an empty label (`..`)".to_owned());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("the label `{label}` begins or ends with `-`"));
        }
        if let Some(bad) = label
            .chars()
            .find(|c| !c.is_ascii_alphanumeric() && *c != '-')
        {
            return Err(format!(
                "the label `{label}` carries {bad:?}, which is not an ASCII alphanumeric or `-`"
            ));
        }
    }
    Ok(())
}

/// Raw mirror of [`EgressAuthority`], decoded so [`EgressAuthority::new`]'s
/// rule runs on deserialize too — a capsule's allowlist that skipped
/// construction would carry an entry the rule refuses.
#[derive(Deserialize)]
struct EgressAuthorityRaw {
    host: SmolStr,
    port: u16,
}

impl<'de> Deserialize<'de> for EgressAuthority {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = EgressAuthorityRaw::deserialize(deserializer)?;
        Self::new(raw.host.as_str(), raw.port).map_err(serde::de::Error::custom)
    }
}
