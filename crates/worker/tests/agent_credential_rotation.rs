//! The worker's credential lift against a MOCK rotating ChatGPT token issuer.
//!
//! A binary of its own, not a `kata-worker --lib` cell: the mock issuer binds
//! `127.0.0.1`, which an offline network namespace (`lo` down) refuses, and the
//! lib suite is kept loopback-free so it runs whole inside such a capsule. This
//! binary is in the default suite, so `just test` and `just gate` run it on every
//! host.

#[path = "fixtures/mock_issuer.rs"]
mod mock_issuer;

use std::collections::BTreeMap;

use kata_types::agent::AdapterKind;
use kata_types::execution_contract::{
    AgentTurnSpec, ArtifactId, CredentialSource, TurnCredentialRef,
};
use kata_types::metering::CredentialMode;
use kata_types::primitives::ContentHash;
use kata_worker::agent_credential::{
    AgentCredentialSource, ResolvedAgentCredential, resolve_agent_credential,
};
use kata_worker::owner_home::KataLoginsDir;

/// A subscription `kata_login` turn of the OpenAI nanocode kind.
fn subscription_turn() -> AgentTurnSpec {
    AgentTurnSpec {
        adapter: AdapterKind::NanocodeOpenai,
        provider: None,
        model: None,
        reasoning_effort: None,
        output_schema: None,
        prompt: ArtifactId(ContentHash::new([0x11; 32])),
        credential: Some(TurnCredentialRef {
            mode: CredentialMode::Subscription,
            source: CredentialSource::KataLogin,
        }),
        env: BTreeMap::new(),
    }
}

/// The bearer an OpenAI harness credential presents to the model provider.
fn openai_bearer(resolved: &ResolvedAgentCredential) -> String {
    let Some(harness) = resolved.turn_credential.as_ref() else {
        panic!("the in-process carrier");
    };
    let Some(kata_agent_nanocode::HarnessAuth::OpenAi(auth)) =
        harness.downcast_ref::<kata_agent_nanocode::HarnessAuth>()
    else {
        panic!("the OpenAI arm");
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(auth.snapshot())
        .expect("a snapshot")
        .bearer()
        .to_owned()
}

/// **Two refreshes of one login file rotate it once.** Two credential
/// sources over the SAME ChatGPT login (two loads, each its own nanocode
/// subscription and its own open of the lock file, as two processes have)
/// resolve at once a login whose access token is already expired, against a
/// MOCK issuer that rotates the refresh token on each exchange, holds each
/// rotation for 400 ms, and refuses a rotated token as reused. The issuer
/// rotates exactly once and sees no reuse; both turns present the token
/// that one rotation minted; and the file, read raw, holds the rotated
/// refresh token at nanocode generation 1.
///
/// **Would red if:** the refresh did not hold the store's lock across the
/// issuer round trip, or presented a refresh token the store no longer
/// holds (two rotations, or one refused as reuse).
#[test]
fn two_refreshes_of_one_file_rotate_once() {
    let issuer =
        mock_issuer::MockIssuer::start("acct-owner", "rt-0", std::time::Duration::from_millis(400));
    let owner = tempfile::tempdir().unwrap();
    let logins = kata_agent_nanocode::credential::logins_dir(owner.path());
    let local = kata_agent_nanocode::credential::Issuer::local_for_test(&issuer.url);
    kata_agent_nanocode::credential::store_chatgpt_seed_for_test(
        &logins,
        &mock_issuer::access_token("acct-owner", mock_issuer::now_secs() - 60, 0),
        "rt-0",
        "acct-owner",
        &local,
    )
    .expect("the seeded login");
    let spec = subscription_turn();
    let start = std::sync::Barrier::new(2);
    let bearers = std::thread::scope(|scope| {
        let turns = [0, 1].map(|_| {
            let source = AgentCredentialSource::for_test(BTreeMap::new())
                .with_logins_dir(KataLoginsDir::Resolved(logins.clone()))
                .with_login_issuer(local.clone());
            let (spec, start) = (&spec, &start);
            scope.spawn(move || {
                start.wait();
                resolve_agent_credential(spec, &source)
                    .map(|resolved| openai_bearer(&resolved))
                    .map_err(|error| error.to_string())
            })
        });
        turns.map(|turn| turn.join().expect("the turn's thread"))
    });
    assert_eq!(
        (issuer.rotations(), issuer.reused()),
        (1, 0),
        "one rotation and no reuse: {bearers:?}"
    );
    let payload = |token: &str| token.split('.').nth(1).map(str::to_owned);
    for bearer in &bearers {
        let bearer = bearer.as_ref().expect("both turns load the login");
        let claims: serde_json::Value = serde_json::from_slice(
            &base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                payload(bearer).expect("a JWT"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["serial"], 1, "the one rotation's token: {claims}");
    }
    assert_eq!(bearers[0], bearers[1]);
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(logins.join("openai-chatgpt.json")).unwrap())
            .unwrap();
    let state: serde_json::Value =
        serde_json::from_str(stored["state"].as_str().expect("the opaque state")).unwrap();
    assert_eq!(state["credential"]["refresh_token"], "rt-1", "{state}");
    assert_eq!(state["credential"]["generation"], 1, "{state}");
}
