use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kata_types::agent::{AdapterKind, AgentProviderConfig};
use kata_types::metering::CredentialMode;

use crate::auth::{GatewayAuthConfig, GatewayRefillOutcome, SliceRefillRequester, WorkerAuth};
use crate::chatgpt::{
    ChatGptCredentialRecord, PersistedChatGptState, commit_chatgpt_seed, encode_chatgpt_store,
    login_openai_chatgpt_with_issuer, login_openai_device_code_with_ttl, parse_chatgpt_store,
    read_chatgpt_store,
};
use crate::claude::{
    ClaudeEndpoints, ClaudeStoredRecord, encode_claude_record, login_claude_browser_on,
    login_claude_manual_on, resolve_claude_token,
};
use crate::dpop::{DpopKey, verify_dpop_proof, wrap_raw_p256_scalar_to_pkcs8};
use crate::fs_guard::{
    acquire_flock, lock_path_for, now_ms, now_u64_ms, now_u64_secs, on_own_runtime,
    write_owner_only,
};
use crate::google::{
    AntigravityCredentials, GoogleAiPlanClient, GoogleAiPlanCredentials, GoogleAiPlanEndpoints,
    GoogleAntigravityConfig, login_google_ai_plan_browser_on, login_google_ai_plan_manual_on,
    resolve_google_ai_plan_token, resolve_google_antigravity_token,
};
use crate::*;

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn logins() -> (tempfile::TempDir, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let dir = logins_dir(home.path());
    ensure_logins_dir(&dir, LoginFile::OpenAiApiKey).unwrap();
    (home, dir)
}

fn names(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn jwt(claims: &serde_json::Value) -> String {
    let encode = |v: &serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
    format!(
        "{}.{}.sig",
        encode(&serde_json::json!({"alg": "none"})),
        encode(claims)
    )
}

fn access_token(account: &str, exp_secs: i64) -> String {
    jwt(&serde_json::json!({
        "exp": exp_secs,
        "https://api.openai.com/auth": {"chatgpt_account_id": account},
    }))
}

fn chatgpt_token(account: &str, exp_secs: i64, serial: usize) -> String {
    jwt(&serde_json::json!({
        "exp": exp_secs,
        "serial": serial,
        "https://api.openai.com/auth": {"chatgpt_account_id": account},
    }))
}

fn now_secs_i64() -> i64 {
    i64::try_from(now_u64_secs()).unwrap()
}

fn seed_chatgpt(dir: &Path, access: &str, refresh: &str, account: &str) {
    on_own_runtime(commit_chatgpt_seed(
        dir,
        access.to_owned(),
        refresh.to_owned(),
        account.to_owned(),
        false,
    ))
    .unwrap();
}

fn seed_claude(dir: &Path, access: &str, refresh: &str, expires_at_ms: u64, revision: u64) {
    let rec = ClaudeStoredRecord {
        revision,
        binding: ClaudeEndpoints::default().default_binding(),
        access_token: access.to_owned(),
        refresh_token: refresh.to_owned(),
        expires_at_ms,
        refresh_expires_at_ms: Some(expires_at_ms.saturating_add(86_400_000)),
        scopes: vec!["user:profile".to_owned(), "user:inference".to_owned()],
        account_id: "acct-owner".to_owned(),
        organization_id: "org-owner".to_owned(),
    };
    let path = LoginFile::AnthropicClaude.path(dir);
    let bytes = encode_claude_record(&path, &rec).unwrap();
    write_owner_only(&path, &bytes).unwrap();
}

fn seed_google_antigravity(dir: &Path, access: &str, refresh: &str, expires_at_s: u64) {
    let creds = AntigravityCredentials {
        access_token: access.to_owned(),
        refresh_token: refresh.to_owned(),
        expires_at: expires_at_s,
        project: "proj-antigravity-owner".to_owned(),
        revision: None,
    };
    write_owner_only(
        &LoginFile::GoogleAntigravity.path(dir),
        &serde_json::to_vec(&creds).unwrap(),
    )
    .unwrap();
}

fn seed_google_ai_plan_legacy_scalar(dir: &Path, access: &str, refresh: &str, expires_at_s: u64) {
    let creds = GoogleAiPlanCredentials {
        client: GoogleAiPlanClient {
            client_id: "google-ai-plan-client.apps.googleusercontent.com".to_owned(),
            client_secret: "mock-plan-secret".to_owned(),
        },
        access_token: access.to_owned(),
        refresh_token: refresh.to_owned(),
        expires_at: expires_at_s,
        dpop_key: URL_SAFE_NO_PAD.encode([1_u8; 32]),
        dpop_nonce: None,
    };
    write_owner_only(
        &LoginFile::GoogleAiPlan.path(dir),
        &serde_json::to_vec(&creds).unwrap(),
    )
    .unwrap();
}

fn read_http_request(
    stream: &std::net::TcpStream,
) -> (String, String, BTreeMap<String, String>, Vec<u8>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    reader.read_line(&mut req_line).unwrap();
    let mut words = req_line.split_whitespace();
    let method = words.next().unwrap_or_default().to_owned();
    let path = words.next().unwrap_or_default().to_owned();
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0_u8; len];
    reader.read_exact(&mut body).unwrap();
    (method, path, headers, body)
}

fn write_json_response(
    mut stream: std::net::TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &serde_json::Value,
) {
    let text = body.to_string();
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        text.len()
    );
    for (k, v) in extra_headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(text.as_bytes());
}

fn form_decode(body: &[u8]) -> BTreeMap<String, String> {
    let url = reqwest::Url::parse(&format!(
        "http://localhost/?{}",
        std::str::from_utf8(body).unwrap()
    ))
    .unwrap();
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

// ── 1. Owner-only filesystem checks ─────────────────────────────────────────

#[test]
fn a_group_readable_login_file_refuses() {
    let (_home, dir) = logins();
    store_api_key(&dir, LoginFile::OpenAiApiKey, "sk-owner").unwrap();
    let path = LoginFile::OpenAiApiKey.path(&dir);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let loaded = load(
        &dir,
        AdapterKind::NanocodeOpenai,
        CredentialMode::ApiKey,
        &Issuer::default(),
    )
    .unwrap();
    assert_eq!(loaded.scrub, ["sk-owner"]);

    let refused = |dir: &Path| {
        load(
            dir,
            AdapterKind::NanocodeOpenai,
            CredentialMode::ApiKey,
            &Issuer::default(),
        )
        .expect_err("an insecure login must refuse")
    };
    for mode in [0o640, 0o604, 0o620] {
        set_mode(&path, mode);
        let error = refused(&dir);
        assert!(
            matches!(error, KataLoginError::Insecure { .. }),
            "{mode:o}: {error}"
        );
        assert_eq!(error.refusal(), "credential_unavailable");
        assert!(error.to_string().contains("openai-api-key"), "{error}");
    }
    set_mode(&path, 0o600);

    let alias = dir.join("alias");
    std::fs::hard_link(&path, &alias).unwrap();
    assert!(refused(&dir).to_string().contains("links"));
    std::fs::remove_file(&alias).unwrap();

    let real = dir.join("real-key");
    std::fs::rename(&path, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    assert!(refused(&dir).to_string().contains("symlink"));
    std::fs::remove_file(&path).unwrap();
    std::fs::rename(&real, &path).unwrap();

    set_mode(&dir, 0o750);
    let error = refused(&dir);
    assert!(error.to_string().contains("chmod 700"), "{error}");
    set_mode(&dir, 0o700);
    load(
        &dir,
        AdapterKind::NanocodeOpenai,
        CredentialMode::ApiKey,
        &Issuer::default(),
    )
    .expect("restored to owner-only, the key loads again");
}

#[test]
fn a_symlink_logins_directory_refuses() {
    let root = tempfile::tempdir().unwrap();
    let real_dir = root.path().join("real-logins");
    ensure_logins_dir(&real_dir, LoginFile::OpenAiApiKey).unwrap();
    let link_dir = root.path().join("link-logins");
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

    let err = check_logins_dir(&link_dir, LoginFile::OpenAiApiKey).unwrap_err();
    assert!(matches!(err, KataLoginError::Insecure { .. }), "{err}");
    assert!(err.to_string().contains("symlink"), "{err}");
}

fn run_printed_fix(refusal: &str) {
    let (_, command) = refusal
        .rsplit_once("fix: ")
        .unwrap_or_else(|| panic!("the refusal prints no fix: {refusal}"));
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(command)
        .status()
        .unwrap();
    assert!(status.success(), "`{command}` failed: {status}");
}

#[test]
fn a_login_store_mode_refusal_prints_the_chmod_that_fixes_it() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("my home");
    let dir = logins_dir(&home);
    ensure_logins_dir(&dir, LoginFile::OpenAiApiKey).unwrap();
    store_api_key(&dir, LoginFile::OpenAiApiKey, "sk-owner").unwrap();
    let path = LoginFile::OpenAiApiKey.path(&dir);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

    set_mode(&dir, 0o750);
    let refusal = check_logins_dir(&dir, LoginFile::OpenAiApiKey)
        .unwrap_err()
        .to_string();
    assert!(
        refusal.ends_with(&format!("fix: chmod 700 '{}'", dir.display())),
        "{refusal}"
    );
    run_printed_fix(&refusal);
    assert_eq!(mode(&dir), 0o700);

    set_mode(&path, 0o640);
    let refusal = check_login_file(&path, LoginFile::OpenAiApiKey)
        .unwrap_err()
        .to_string();
    assert!(
        refusal.ends_with(&format!("fix: chmod 600 '{}'", path.display())),
        "{refusal}"
    );
    run_printed_fix(&refusal);
    assert_eq!(mode(&path), 0o600);
    load(
        &dir,
        AdapterKind::NanocodeOpenai,
        CredentialMode::ApiKey,
        &Issuer::default(),
    )
    .expect("the printed fixes are the whole fix");
}

#[test]
fn a_login_path_another_account_owns_is_refused_with_why() {
    let euid = rustix::process::geteuid().as_raw();
    let usr = std::fs::symlink_metadata("/usr").unwrap();
    let passwd = std::fs::symlink_metadata("/etc/passwd").unwrap();
    assert!(usr.is_dir() && usr.uid() != euid);
    assert!(passwd.is_file() && passwd.nlink() == 1 && passwd.uid() != euid);

    for refusal in [
        check_logins_dir(Path::new("/usr"), LoginFile::OpenAiApiKey)
            .unwrap_err()
            .to_string(),
        check_login_file(Path::new("/etc/passwd"), LoginFile::OpenAiApiKey)
            .unwrap_err()
            .to_string(),
    ] {
        assert!(
            refusal.contains(&format!(
                "refused: uid 0 owns it, not you (uid {euid}); kata keeps a login only where no \
                 other account can read or replace it"
            )),
            "{refusal}"
        );
        assert!(!refusal.contains("fix: "), "{refusal}");
        assert!(!refusal.contains("chown"), "{refusal}");
    }
}

#[test]
fn a_mode_reads_only_its_own_file() {
    let (_home, dir) = logins();
    store_api_key(&dir, LoginFile::OpenAiApiKey, "sk-owner").unwrap();
    store_api_key(&dir, LoginFile::AnthropicApiKey, "sk-ant-owner").unwrap();

    let error = load(
        &dir,
        AdapterKind::NanocodeOpenai,
        CredentialMode::Subscription,
        &Issuer::default(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        KataLoginError::Absent {
            file: LoginFile::OpenAiChatGpt,
            ..
        }
    ));
    assert!(error.to_string().contains("run `kata-worker login openai`"));

    let error = load(
        &dir,
        AdapterKind::NanocodeAnthropic,
        CredentialMode::Subscription,
        &Issuer::default(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        KataLoginError::Absent {
            file: LoginFile::AnthropicClaude,
            ..
        }
    ));
    assert!(
        error
            .to_string()
            .contains("run `kata-worker login anthropic`")
    );
}

#[test]
fn the_login_lookup_refuses_exactly_the_modes_the_check_refuses() {
    let mut harness_kinds = 0;
    for kind in AdapterKind::ALL {
        let provider = LoginProvider::of_kind(kind);
        harness_kinds += 1;
        for mode in [CredentialMode::ApiKey, CredentialMode::Subscription] {
            assert_eq!(
                provider.file(mode).is_some(),
                kind.serves_credential_mode(mode),
                "{kind:?} under {mode:?}"
            );
        }
    }
    assert_eq!(harness_kinds, 3);
}

// ── 2. API key validation & `is_sendable_api_key` ───────────────────────────

#[test]
fn an_api_key_with_whitespace_is_not_stored() {
    let (_home, dir) = logins();
    for key in ["", "sk one", "sk-one\n", "sk\tone", "sk-one\r", "sk\x7fone"] {
        let error = store_api_key(&dir, LoginFile::AnthropicApiKey, key).unwrap_err();
        assert!(
            matches!(error, KataLoginError::KeyRefused { .. }),
            "{key:?}"
        );
        assert!(error.to_string().contains("nothing was written"), "{error}");
    }
    assert!(!LoginFile::AnthropicApiKey.path(&dir).exists());
}

#[test]
fn is_sendable_api_key_refuses_control_bytes() {
    assert!(is_sendable_api_key("sk-valid-key-123"));
    assert!(WorkerAuth::is_sendable_api_key("sk-valid-with\ttab"));
    assert!(is_sendable_api_key(""));
    for bad in [
        "sk-newline\n",
        "sk-cr\r",
        "sk-nul\0key",
        "sk-ctrl\x01key",
        "sk-ctrl\x1fkey",
        "sk-del\x7fkey",
    ] {
        assert!(!is_sendable_api_key(bad), "must refuse {bad:?}");
        assert!(!WorkerAuth::is_sendable_api_key(bad), "must refuse {bad:?}");
    }
}

// ── 3. Logout & crashed-copy sweep ──────────────────────────────────────────

#[test]
fn logout_and_remove_provider_remove_only_the_providers_files() {
    let (_home, dir) = logins();
    store_api_key(&dir, LoginFile::OpenAiApiKey, "sk-a").unwrap();
    store_api_key(&dir, LoginFile::AnthropicApiKey, "sk-b").unwrap();

    assert_eq!(
        remove_provider(&dir, LoginProvider::Openai).unwrap().files,
        [LoginFile::OpenAiApiKey]
    );
    assert_eq!(
        login_state(&dir, LoginFile::OpenAiApiKey),
        LoginState::Absent
    );
    assert_eq!(
        login_state(&dir, LoginFile::AnthropicApiKey),
        LoginState::ApiKey
    );
    assert!(logout(&dir, LoginProvider::Openai).unwrap().is_empty());

    let all_status = status(&dir);
    assert_eq!(all_status.len(), LoginFile::ALL.len());
    assert!(all_status.contains(&(LoginFile::AnthropicApiKey, LoginState::ApiKey)));
    assert!(all_status.contains(&(LoginFile::OpenAiApiKey, LoginState::Absent)));
}

#[test]
fn a_crashed_writes_temporary_copy_is_swept_by_logout_and_the_next_write() {
    let (_home, dir) = logins();
    let plant = |name: &str| {
        let path = dir.join(name);
        std::fs::write(&path, "rt-crashed-copy").unwrap();
        set_mode(&path, 0o600);
        path
    };
    let present = |path: &Path| std::fs::symlink_metadata(path).is_ok();
    let seed = |refresh: &str| {
        let token = access_token("acct-owner", now_secs_i64() + 3_600);
        seed_chatgpt(&dir, &token, refresh, "acct-owner");
    };
    seed("rt-0");
    store_api_key(&dir, LoginFile::OpenAiApiKey, "sk-a").unwrap();
    store_api_key(&dir, LoginFile::AnthropicApiKey, "sk-b").unwrap();

    let chatgpt_copy = plant(".openai-chatgpt.json.4242.1700000000000.tmp");
    let key_copy = plant(".openai-api-key.4243.1700000000001.tmp");
    let anthropic_copy = plant(".anthropic-api-key.4244.1700000000002.tmp");
    let staging = plant("openai-chatgpt.login.json");
    let staging_lock = plant("openai-chatgpt.login.json.lock");
    let foreign = [
        plant(".openai-chatgpt.json.tmp"),
        plant(".openai-chatgpt.json.x.1.tmp"),
        plant("openai-chatgpt.json.4242.1700000000000.tmp"),
        plant(".openai-chatgpt.json.4242.1700000000000.tmp.keep"),
        plant(".openai-chatgpt.json.login.4242.1.tmp"),
    ];

    logout(&dir, LoginProvider::Anthropic).unwrap();
    assert!(!present(&anthropic_copy));
    assert!(present(&staging));

    let anthropic_copy = plant(".anthropic-api-key.4244.1700000000002.tmp");
    let removed = logout(&dir, LoginProvider::Openai).unwrap();
    assert!(!present(&staging) && !present(&staging_lock));
    assert!(removed.crashed_copies.contains(&staging), "{removed:?}");
    assert!(!present(&chatgpt_copy));
    assert!(!present(&key_copy));
    assert!(present(&anthropic_copy));
    for path in &foreign {
        assert!(present(path), "{} is not a crash copy", path.display());
    }

    let chatgpt_copy = plant(".openai-chatgpt.json.4242.1700000000003.tmp");
    let key_copy = plant(".openai-api-key.4243.1700000000004.tmp");
    seed("rt-1");
    assert!(!present(&chatgpt_copy));
    assert!(present(&key_copy));

    store_api_key(&dir, LoginFile::OpenAiApiKey, "sk-c").unwrap();
    assert!(!present(&key_copy));
    assert!(present(&anthropic_copy));
    for path in &foreign {
        assert!(present(path));
    }
}

// ── 4. Lock timeout bounded by LOCK_WAIT ────────────────────────────────────

#[test]
fn a_lock_held_past_the_wait_refuses_at_the_wait() {
    let (_home, dir) = logins();
    let target = LoginFile::OpenAiChatGpt.path(&dir);
    let lp = lock_path_for(&target);
    let holder = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lp)
        .unwrap();
    holder.lock().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(4));
        drop(holder);
    });
    let started = Instant::now();
    let refused =
        on_own_runtime(acquire_flock(lp, &target, Duration::from_millis(300))).unwrap_err();
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_secs(2),
        "refused after {waited:?}, not at the 300ms wait: {refused}"
    );
    assert!(
        refused
            .to_string()
            .contains("kept the login's lock past 300ms"),
        "{refused}"
    );
    release.join().unwrap();
}

// ── 5. ChatGPT envelope round-trip, single-flight refresh, device & browser ─

#[test]
fn chatgpt_envelope_round_trips_stringified_and_object_state() {
    let (_home, dir) = logins();
    let exp = now_secs_i64() + 3_600;
    let tok = access_token("acct-owner", exp);
    let path = LoginFile::OpenAiChatGpt.path(&dir);

    // Legacy stringified-JSON state envelope.
    let state = PersistedChatGptState {
        credential: Some(ChatGptCredentialRecord {
            access_token: tok.clone(),
            refresh_token: "rt-str".to_owned(),
            account_id: "acct-owner".to_owned(),
            fedramp: true,
            generation: 4,
            expires_at: Some(exp * 1_000),
        }),
        pending: None,
    };
    let bytes = encode_chatgpt_store(&path, 7, &state).unwrap();
    let raw_val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        raw_val["state"].is_string(),
        "canonical write uses stringified state"
    );
    let parsed = parse_chatgpt_store(&path, &bytes).unwrap();
    assert_eq!(parsed.revision, 7);
    let cred = parsed.state.credential.unwrap();
    assert_eq!(cred.access_token, tok);
    assert_eq!(cred.refresh_token, "rt-str");
    assert_eq!(cred.generation, 4);
    assert!(cred.fedramp);

    // Inline JSON object `state` envelope (also accepted on read).
    let object_env = serde_json::json!({
        "revision": 9,
        "state": {
            "credential": {
                "access_token": tok,
                "refresh_token": "rt-obj",
                "account_id": "acct-owner",
                "fedramp": false,
                "generation": 5,
                "expires_at": exp * 1_000,
            }
        }
    });
    write_owner_only(&path, object_env.to_string().as_bytes()).unwrap();
    assert_eq!(
        login_state(&dir, LoginFile::OpenAiChatGpt),
        LoginState::ChatGpt {
            account_id: Some("acct-owner".into()),
            access_expires_at_ms: Some(exp * 1_000),
            refresh_token: true,
            revision: 9,
        }
    );
    let loaded = load(
        &dir,
        AdapterKind::NanocodeOpenai,
        CredentialMode::Subscription,
        &Issuer::default(),
    )
    .unwrap();
    assert_eq!(loaded.scrub, vec![tok.clone()]);
    assert!(matches!(
        loaded.auth,
        WorkerAuth::ChatGptOAuth {
            ref access_token,
            account_id: Some(ref acct),
            fedramp: false,
            ..
        } if access_token == &tok && acct == "acct-owner"
    ));
}

struct MockRotatingChatGptIssuer {
    url: String,
    state: Arc<Mutex<RotatingState>>,
}

struct RotatingState {
    account: String,
    current_refresh: String,
    rotations: usize,
    reused: usize,
    hold: Duration,
}

impl MockRotatingChatGptIssuer {
    fn start(account: &str, initial_refresh: &str, hold: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(RotatingState {
            account: account.to_owned(),
            current_refresh: initial_refresh.to_owned(),
            rotations: 0,
            reused: 0,
            hold,
        }));
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let st = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let (method, path, _, body) = read_http_request(&stream);
                    if method == "POST" && path == "/oauth/token" {
                        let req: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or_default();
                        let hold = st.lock().unwrap().hold;
                        std::thread::sleep(hold);
                        let mut guard = st.lock().unwrap();
                        if req["grant_type"] == "refresh_token"
                            && req["refresh_token"] == guard.current_refresh
                        {
                            guard.rotations += 1;
                            let next_refresh = format!("rt-{}", guard.rotations);
                            let next_access = chatgpt_token(
                                &guard.account,
                                now_secs_i64() + 3_600,
                                guard.rotations,
                            );
                            guard.current_refresh = next_refresh.clone();
                            let acct = guard.account.clone();
                            drop(guard);
                            write_json_response(
                                stream,
                                "200 OK",
                                &[],
                                &serde_json::json!({
                                    "access_token": next_access,
                                    "refresh_token": next_refresh,
                                    "id_token": jwt(&serde_json::json!({
                                        "https://api.openai.com/auth": {
                                            "chatgpt_account_id": acct
                                        }
                                    })),
                                }),
                            );
                        } else {
                            guard.reused += 1;
                            drop(guard);
                            write_json_response(
                                stream,
                                "401 Unauthorized",
                                &[],
                                &serde_json::json!({"error": "refresh_token_reused"}),
                            );
                        }
                    } else {
                        write_json_response(
                            stream,
                            "404 Not Found",
                            &[],
                            &serde_json::json!({"error": "not_found"}),
                        );
                    }
                });
            }
        });
        Self { url, state }
    }

    fn counts(&self) -> (usize, usize) {
        let g = self.state.lock().unwrap();
        (g.rotations, g.reused)
    }
}

#[test]
fn two_concurrent_chatgpt_refreshes_rotate_once_without_double_spend() {
    let issuer = MockRotatingChatGptIssuer::start("acct-owner", "rt-0", Duration::from_millis(250));
    let (_home, dir) = logins();
    let local = Issuer::local_for_test(&issuer.url);
    store_chatgpt_seed_for_test(
        &dir,
        &chatgpt_token("acct-owner", now_secs_i64() - 60, 0),
        "rt-0",
        "acct-owner",
        &local,
    )
    .unwrap();

    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let handles = [0, 1].map(|_| {
            let dir = &dir;
            let local = &local;
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                load(
                    dir,
                    AdapterKind::NanocodeOpenai,
                    CredentialMode::Subscription,
                    local,
                )
                .map(|loaded| loaded.scrub[0].clone())
                .map_err(|e| e.to_string())
            })
        });
        handles.map(|h| h.join().unwrap())
    });

    assert_eq!(issuer.counts(), (1, 0), "exactly one rotation, zero reuse");
    let t0 = results[0].as_ref().expect("first caller succeeded");
    let t1 = results[1].as_ref().expect("second caller adopted rotation");
    assert_eq!(t0, t1);

    // Verify committed store on disk has revision bumped, rt-1, and generation 1.
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(LoginFile::OpenAiChatGpt.path(&dir)).unwrap())
            .unwrap();
    assert_eq!(raw["revision"], 2);
    let inner: serde_json::Value = serde_json::from_str(raw["state"].as_str().unwrap()).unwrap();
    assert_eq!(inner["credential"]["refresh_token"], "rt-1");
    assert_eq!(inner["credential"]["generation"], 1);
    assert_eq!(inner["credential"]["access_token"], *t0);
}

#[test]
fn chatgpt_reactive_401_refresh_coalesces_and_updates_scrub_values() {
    let issuer = MockRotatingChatGptIssuer::start("acct-owner", "rt-0", Duration::from_millis(150));
    let (_home, dir) = logins();
    let local = Issuer::local_for_test(&issuer.url);
    let initial_tok = chatgpt_token("acct-owner", now_secs_i64() + 3_600, 0);
    store_chatgpt_seed_for_test(&dir, &initial_tok, "rt-0", "acct-owner", &local).unwrap();

    let loaded = load(
        &dir,
        AdapterKind::NanocodeOpenai,
        CredentialMode::Subscription,
        &local,
    )
    .unwrap();
    assert_eq!(loaded.auth.scrub_values(), vec![initial_tok.clone()]);

    let auth_a = loaded.auth.clone();
    let auth_b = loaded.auth.clone();
    let rejected = initial_tok.clone();
    let (res_a, res_b) = on_own_runtime(async move {
        let (a, b) = tokio::join!(
            auth_a.refresh_http_auth_after_unauthorized(&rejected),
            auth_b.refresh_http_auth_after_unauthorized(&rejected),
        );
        Ok((a?, b?))
    })
    .unwrap();

    assert_eq!(issuer.counts(), (1, 0));
    assert_eq!(res_a.bearer_token(), res_b.bearer_token());
    let rotated = res_a.bearer_token().unwrap().to_owned();
    assert_ne!(rotated, initial_tok);
    let scrub = loaded.auth.scrub_values();
    assert!(scrub.contains(&initial_tok), "{scrub:?}");
    assert!(scrub.contains(&rotated), "{scrub:?}");
}

#[test]
fn a_failed_refresh_refuses_only_an_expired_token() {
    let issuer = Issuer::local_for_test("http://127.0.0.1:1");
    let (_home, dir) = logins();
    let live = access_token("acct-owner", now_secs_i64() + 120);
    seed_chatgpt(&dir, &live, "rt-0", "acct-owner");
    let loaded = load(
        &dir,
        AdapterKind::NanocodeOpenai,
        CredentialMode::Subscription,
        &issuer,
    )
    .expect("token with 2 minutes left loads even if issuer is unreachable");
    assert_eq!(loaded.scrub, vec![live]);

    let (_home2, dir2) = logins();
    let dead = access_token("acct-owner", now_secs_i64() - 60);
    seed_chatgpt(&dir2, &dead, "rt-0", "acct-owner");
    let err = load(
        &dir2,
        AdapterKind::NanocodeOpenai,
        CredentialMode::Subscription,
        &issuer,
    )
    .unwrap_err();
    assert_eq!(err.refusal(), "credential_expired", "{err}");
}

// ── Mock OpenAI Device Issuer ───────────────────────────────────────────────

#[derive(Clone, Debug)]
struct DeviceScript {
    usercode_status: u16,
    interval: &'static str,
    pending_polls: usize,
    pending_status: u16,
    poll_refusal: Option<u16>,
}

impl Default for DeviceScript {
    fn default() -> Self {
        Self {
            usercode_status: 200,
            interval: "1",
            pending_polls: 0,
            pending_status: 403,
            poll_refusal: None,
        }
    }
}

#[derive(Default)]
struct DeviceSeen {
    usercodes: usize,
    polls: Vec<Instant>,
    exchanges: usize,
    minted_access: Option<String>,
}

struct MockDeviceIssuer {
    url: String,
    seen: Arc<Mutex<DeviceSeen>>,
}

impl MockDeviceIssuer {
    const USER_CODE: &'static str = "CODE-12345";
    const ACCOUNT: &'static str = "acct-device";
    const MINTED_REFRESH: &'static str = "rt-device";

    fn start(script: DeviceScript) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(DeviceSeen::default()));
        let shared = Arc::clone(&seen);
        let thread_url = url.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let (st, sc, u) = (Arc::clone(&shared), script.clone(), thread_url.clone());
                std::thread::spawn(move || {
                    let (method, path, headers, body) = read_http_request(&stream);
                    let ct = headers.get("content-type").map_or("", String::as_str);
                    match (method.as_str(), path.as_str()) {
                        ("POST", "/api/accounts/deviceauth/usercode") => {
                            let val: serde_json::Value =
                                serde_json::from_slice(&body).unwrap_or_default();
                            if ct != "application/json"
                                || val
                                    != serde_json::json!({"client_id": DEFAULT_CHATGPT_CLIENT_ID})
                            {
                                write_json_response(
                                    stream,
                                    "400 Bad Request",
                                    &[],
                                    &serde_json::json!({"error": "bad_usercode"}),
                                );
                                return;
                            }
                            st.lock().unwrap().usercodes += 1;
                            if sc.usercode_status == 200 {
                                write_json_response(
                                    stream,
                                    "200 OK",
                                    &[],
                                    &serde_json::json!({
                                        "device_auth_id": "device-auth-123",
                                        "user_code": Self::USER_CODE,
                                        "interval": sc.interval,
                                    }),
                                );
                            } else {
                                write_json_response(
                                    stream,
                                    &format!("{} Mock", sc.usercode_status),
                                    &[],
                                    &serde_json::json!({}),
                                );
                            }
                        }
                        ("POST", "/api/accounts/deviceauth/token") => {
                            let val: serde_json::Value =
                                serde_json::from_slice(&body).unwrap_or_default();
                            if ct != "application/json"
                                || val
                                    != serde_json::json!({
                                        "device_auth_id": "device-auth-123",
                                        "user_code": Self::USER_CODE
                                    })
                            {
                                write_json_response(
                                    stream,
                                    "400 Bad Request",
                                    &[],
                                    &serde_json::json!({"error": "bad_poll"}),
                                );
                                return;
                            }
                            let mut guard = st.lock().unwrap();
                            guard.polls.push(Instant::now());
                            let count = guard.polls.len();
                            drop(guard);
                            if count <= sc.pending_polls {
                                write_json_response(
                                    stream,
                                    &format!("{} Pending", sc.pending_status),
                                    &[],
                                    &serde_json::json!({}),
                                );
                            } else if let Some(refusal) = sc.poll_refusal {
                                write_json_response(
                                    stream,
                                    &format!("{refusal} Refused"),
                                    &[],
                                    &serde_json::json!({}),
                                );
                            } else {
                                write_json_response(
                                    stream,
                                    "200 OK",
                                    &[],
                                    &serde_json::json!({
                                        "authorization_code": "poll-code-321",
                                        "code_verifier": "code-verifier-321",
                                    }),
                                );
                            }
                        }
                        ("POST", "/oauth/token") => {
                            let form = form_decode(&body);
                            let expected_redirect = format!("{u}/deviceauth/callback");
                            if ct != "application/x-www-form-urlencoded"
                                || form.get("grant_type").map(String::as_str)
                                    != Some("authorization_code")
                                || form.get("client_id").map(String::as_str)
                                    != Some(DEFAULT_CHATGPT_CLIENT_ID)
                                || form.get("redirect_uri").map(String::as_str)
                                    != Some(expected_redirect.as_str())
                                || form.get("code").map(String::as_str) != Some("poll-code-321")
                                || form.get("code_verifier").map(String::as_str)
                                    != Some("code-verifier-321")
                            {
                                write_json_response(
                                    stream,
                                    "400 Bad Request",
                                    &[],
                                    &serde_json::json!({"error": "bad_exchange"}),
                                );
                                return;
                            }
                            let minted = access_token(Self::ACCOUNT, now_secs_i64() + 3_600);
                            {
                                let mut guard = st.lock().unwrap();
                                guard.exchanges += 1;
                                guard.minted_access = Some(minted.clone());
                            }
                            write_json_response(
                                stream,
                                "200 OK",
                                &[],
                                &serde_json::json!({
                                    "id_token": jwt(&serde_json::json!({
                                        "https://api.openai.com/auth": {
                                            "chatgpt_account_id": Self::ACCOUNT
                                        }
                                    })),
                                    "access_token": minted,
                                    "refresh_token": Self::MINTED_REFRESH,
                                }),
                            );
                        }
                        _ => write_json_response(
                            stream,
                            "404 Not Found",
                            &[],
                            &serde_json::json!({"error": "not_found"}),
                        ),
                    }
                });
            }
        });
        Self { url, seen }
    }
}

#[test]
fn a_device_login_stores_the_login_the_browser_login_stores() {
    let issuer = MockDeviceIssuer::start(DeviceScript {
        pending_polls: 2,
        ..DeviceScript::default()
    });
    let home = tempfile::tempdir().unwrap();
    let dir = logins_dir(home.path());
    let shown = Mutex::new(None);
    let local = Issuer::local_for_test(&issuer.url);
    let account = on_own_runtime(login_openai_device_code(
        &dir,
        &local,
        |code| *shown.lock().unwrap() = Some(code.clone()),
        std::future::pending(),
    ))
    .expect("approved device login");
    assert_eq!(account.account_id, MockDeviceIssuer::ACCOUNT);

    let shown = shown.into_inner().unwrap().unwrap();
    assert_eq!(
        shown.verification_url,
        format!("{}/codex/device", issuer.url)
    );
    assert_eq!(shown.user_code, MockDeviceIssuer::USER_CODE);
    assert!(shown.expires_at_ms > now_ms());

    let seen = issuer.seen.lock().unwrap();
    assert_eq!((seen.usercodes, seen.exchanges), (1, 1));
    assert_eq!(seen.polls.len(), 3);
    for pair in seen.polls.windows(2) {
        assert!(pair[1] - pair[0] >= Duration::from_millis(900));
    }
    let minted = seen.minted_access.clone().unwrap();
    drop(seen);

    let path = LoginFile::OpenAiChatGpt.path(&dir);
    check_login_file(&path, LoginFile::OpenAiChatGpt).unwrap();
    let loaded = load(
        &dir,
        AdapterKind::NanocodeOpenai,
        CredentialMode::Subscription,
        &local,
    )
    .unwrap();
    assert_eq!(loaded.scrub, vec![minted.clone()]);
    assert_eq!(
        names(&dir),
        ["openai-chatgpt.json", "openai-chatgpt.json.lock"]
    );

    // Equal on-disk structure to a seeded/browser login.
    let browser_home = tempfile::tempdir().unwrap();
    let browser = logins_dir(browser_home.path());
    seed_chatgpt(
        &browser,
        &minted,
        MockDeviceIssuer::MINTED_REFRESH,
        MockDeviceIssuer::ACCOUNT,
    );
    let read_pair = |d: &Path| {
        let snap = read_chatgpt_store(&LoginFile::OpenAiChatGpt.path(d)).unwrap();
        let c = snap.state.credential.unwrap();
        (
            snap.revision,
            c.access_token,
            c.refresh_token,
            c.account_id,
            c.generation,
        )
    };
    assert_eq!(read_pair(&dir), read_pair(&browser));
}

#[test]
fn a_refused_device_login_stores_nothing_and_keeps_the_earlier_login() {
    let cases = [
        (
            DeviceScript {
                usercode_status: 404,
                ..DeviceScript::default()
            },
            [
                "device_code_not_enabled",
                "\"device code login is not enabled for this Codex server. Use the browser login \
                 or verify the server URL.\"",
                "`kata-worker login openai --browser`",
            ],
        ),
        (
            DeviceScript {
                pending_polls: 1,
                poll_refusal: Some(401),
                ..DeviceScript::default()
            },
            [
                "device_code_refused",
                "HTTP 401 to the approval poll",
                "nothing was stored",
            ],
        ),
    ];

    for (script, needles) in cases {
        let issuer = MockDeviceIssuer::start(script.clone());
        let fresh_home = tempfile::tempdir().unwrap();
        let fresh = logins_dir(fresh_home.path());
        let err = on_own_runtime(login_openai_device_code(
            &fresh,
            &Issuer::local_for_test(&issuer.url),
            |_| {},
            std::future::pending(),
        ))
        .unwrap_err()
        .to_string();
        for needle in needles {
            assert!(err.contains(needle), "{script:?}: {err}");
        }
        assert!(names(&fresh).is_empty());

        let issuer = MockDeviceIssuer::start(script.clone());
        let earlier_home = tempfile::tempdir().unwrap();
        let earlier = logins_dir(earlier_home.path());
        seed_chatgpt(
            &earlier,
            &access_token("acct-earlier", now_secs_i64() + 3_600),
            "rt-0",
            "acct-earlier",
        );
        let path = LoginFile::OpenAiChatGpt.path(&earlier);
        let before = (names(&earlier), std::fs::read(&path).unwrap());
        let res = on_own_runtime(login_openai_device_code(
            &earlier,
            &Issuer::local_for_test(&issuer.url),
            |_| {},
            std::future::pending(),
        ));
        assert!(res.is_err());
        assert_eq!((names(&earlier), std::fs::read(&path).unwrap()), before);
    }
}

#[test]
fn a_pending_poll_answered_404_keeps_polling_and_later_refusal_names_own_status() {
    let issuer = MockDeviceIssuer::start(DeviceScript {
        pending_polls: 2,
        pending_status: 404,
        poll_refusal: Some(401),
        ..DeviceScript::default()
    });
    let home = tempfile::tempdir().unwrap();
    let dir = logins_dir(home.path());
    let err = on_own_runtime(login_openai_device_code(
        &dir,
        &Issuer::local_for_test(&issuer.url),
        |_| {},
        std::future::pending(),
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains("device_code_refused"), "{err}");
    assert!(err.contains("HTTP 401 to the approval poll"), "{err}");
    assert!(!err.contains("HTTP 404"), "{err}");
    assert_eq!(issuer.seen.lock().unwrap().polls.len(), 3);
    assert!(names(&dir).is_empty());
}

#[test]
fn an_expired_device_code_stores_nothing() {
    let issuer = MockDeviceIssuer::start(DeviceScript {
        pending_polls: usize::MAX,
        ..DeviceScript::default()
    });
    let home = tempfile::tempdir().unwrap();
    let dir = logins_dir(home.path());
    let err = on_own_runtime(login_openai_device_code_with_ttl(
        &dir,
        &Issuer::local_for_test(&issuer.url),
        10,
        |_| {},
        std::future::pending(),
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains("device_code_expired"), "{err}");
    assert!(err.contains("nothing was stored"), "{err}");
    assert!(names(&dir).is_empty());
}

#[test]
fn an_interrupted_device_login_stores_nothing() {
    for earlier in [false, true] {
        let issuer = MockDeviceIssuer::start(DeviceScript {
            pending_polls: usize::MAX,
            ..DeviceScript::default()
        });
        let home = tempfile::tempdir().unwrap();
        let dir = logins_dir(home.path());
        if earlier {
            seed_chatgpt(
                &dir,
                &access_token("acct-earlier", now_secs_i64() + 3_600),
                "rt-0",
                "acct-earlier",
            );
        }
        let path = LoginFile::OpenAiChatGpt.path(&dir);
        let before = (names(&dir), std::fs::read(&path).ok());
        let seen = Arc::clone(&issuer.seen);
        let first_poll = async move {
            while seen.lock().unwrap().polls.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let err = on_own_runtime(login_openai_device_code(
            &dir,
            &Issuer::local_for_test(&issuer.url),
            |_| {},
            first_poll,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("device_code_interrupted"), "{err}");
        let after = (names(&dir), std::fs::read(&path).ok());
        if earlier {
            assert_eq!(after, before);
        } else {
            assert_eq!(after, (Vec::new(), None));
        }
    }
}

#[test]
fn chatgpt_browser_pkce_flow_completes_against_mock_issuer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer_url = format!("http://{}", listener.local_addr().unwrap());
    let minted_access = access_token("acct-browser", now_secs_i64() + 3_600);
    let access_clone = minted_access.clone();
    std::thread::spawn(move || {
        if let Ok(stream) = listener.incoming().next().unwrap() {
            let (method, path, _, body) = read_http_request(&stream);
            assert_eq!((method.as_str(), path.as_str()), ("POST", "/oauth/token"));
            let form = form_decode(&body);
            assert_eq!(form["grant_type"], "authorization_code");
            assert_eq!(form["code"], "browser-code-99");
            write_json_response(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({
                    "access_token": access_clone,
                    "refresh_token": "rt-browser",
                    "id_token": jwt(&serde_json::json!({
                        "https://api.openai.com/auth": {
                            "chatgpt_account_id": "acct-browser"
                        }
                    })),
                }),
            );
        }
    });

    let (_home, dir) = logins();
    let local = Issuer::local_for_test(&issuer_url);
    let account = on_own_runtime(login_openai_chatgpt_with_issuer(
        &dir,
        &local,
        &[0],
        |auth_url| {
            let parsed = reqwest::Url::parse(auth_url).unwrap();
            let params: BTreeMap<_, _> = parsed
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let redirect = params["redirect_uri"].clone();
            let state = params["state"].clone();
            std::thread::spawn(move || {
                let u = reqwest::Url::parse(&redirect).unwrap();
                let addr = format!("127.0.0.1:{}", u.port().unwrap());
                let mut conn = std::net::TcpStream::connect(addr).unwrap();
                let req = format!(
                    "GET /auth/callback?code=browser-code-99&state={state} HTTP/1.1\r\nHost: \
                     localhost\r\nConnection: close\r\n\r\n"
                );
                conn.write_all(req.as_bytes()).unwrap();
                let mut reply = String::new();
                let _ = conn.read_to_string(&mut reply);
                assert!(reply.contains("200 OK"), "{reply}");
            });
        },
    ))
    .unwrap();
    assert_eq!(account.account_id, "acct-browser");
    let loaded = load(
        &dir,
        AdapterKind::NanocodeOpenai,
        CredentialMode::Subscription,
        &local,
    )
    .unwrap();
    assert_eq!(loaded.scrub, vec![minted_access]);
}

// ── 6. Claude subscription OAuth store, refresh, manual & browser flows ─────

#[test]
fn claude_envelope_loads_merges_beta_and_serializes_concurrent_refresh() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let refresh_count = Arc::new(Mutex::new(0_usize));
    let rc_clone = Arc::clone(&refresh_count);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let rc = Arc::clone(&rc_clone);
            std::thread::spawn(move || {
                let (method, path, _, body) = read_http_request(&stream);
                if method == "POST" && path == "/v1/oauth/token" {
                    let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                    std::thread::sleep(Duration::from_millis(200));
                    let mut count = rc.lock().unwrap();
                    *count += 1;
                    assert_eq!(req["grant_type"], "refresh_token");
                    assert_eq!(req["refresh_token"], "rt-claude-0");
                    // Must strip org:create_api_key from refresh scope.
                    assert!(
                        !req["scope"]
                            .as_str()
                            .unwrap_or_default()
                            .contains("org:create_api_key")
                    );
                    write_json_response(
                        stream,
                        "200 OK",
                        &[],
                        &serde_json::json!({
                            "access_token": "claude-access-rotated",
                            "refresh_token": "rt-claude-1",
                            "expires_in": 3600,
                            "scope": "user:profile user:inference",
                            "account": {"uuid": "acct-owner"},
                            "organization": {"uuid": "org-owner"},
                        }),
                    );
                } else {
                    write_json_response(
                        stream,
                        "404 Not Found",
                        &[],
                        &serde_json::json!({"error": "not_found"}),
                    );
                }
            });
        }
    });

    let (_home, dir) = logins();
    let fresh_exp = now_u64_ms() + 3_600_000;
    seed_claude(&dir, "claude-access-fresh", "rt-claude-0", fresh_exp, 3);
    assert_eq!(
        login_state(&dir, LoginFile::AnthropicClaude),
        LoginState::Claude {
            account_id: Some("acct-owner".into()),
            organization_id: Some("org-owner".into()),
            access_expires_at_ms: Some(i64::try_from(fresh_exp).unwrap()),
            refresh_token: true,
            revision: 3,
        }
    );

    let loaded = load(
        &dir,
        AdapterKind::NanocodeAnthropic,
        CredentialMode::Subscription,
        &Issuer::default(),
    )
    .unwrap();
    assert!(matches!(loaded.auth, WorkerAuth::ClaudeOAuth { .. }));
    assert_eq!(loaded.scrub, vec!["claude-access-fresh".to_owned()]);

    // Verify ResolvedHttpAuth injects Bearer + merges `anthropic-beta` without duplicating.
    let resolved = on_own_runtime(loaded.auth.resolve_http_auth()).unwrap();
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "anthropic-beta",
        reqwest::header::HeaderValue::from_static("prompt-caching-2024-07-31"),
    );
    resolved.apply_headers(&mut headers).unwrap();
    assert_eq!(headers["authorization"], "Bearer claude-access-fresh");
    assert_eq!(
        headers["anthropic-beta"],
        "prompt-caching-2024-07-31,oauth-2025-04-20"
    );
    // Second application does not duplicate `oauth-2025-04-20`.
    resolved.apply_headers(&mut headers).unwrap();
    assert_eq!(
        headers["anthropic-beta"],
        "prompt-caching-2024-07-31,oauth-2025-04-20"
    );

    // Seed expired token and run two concurrent refreshes across separate locks (flock serializes).
    let expired_ms = now_u64_ms().saturating_sub(60_000);
    seed_claude(&dir, "claude-access-stale", "rt-claude-0", expired_ms, 5);
    let path = LoginFile::AnthropicClaude.path(&dir);
    let endpoints = ClaudeEndpoints {
        token_url: format!("{base_url}/v1/oauth/token"),
        profile_url: format!("{base_url}/api/oauth/profile"),
        ..ClaudeEndpoints::default()
    };
    let barrier = std::sync::Barrier::new(2);
    let tokens = std::thread::scope(|scope| {
        let threads = [0, 1].map(|_| {
            let p = path.clone();
            let ep = endpoints.clone();
            let b = &barrier;
            scope.spawn(move || {
                b.wait();
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                on_own_runtime(resolve_claude_token(&p, &ep, &lock, LOCK_WAIT, None))
                    .unwrap()
                    .access_token
            })
        });
        threads.map(|t| t.join().unwrap())
    });
    assert_eq!(*refresh_count.lock().unwrap(), 1);
    assert_eq!(tokens, ["claude-access-rotated", "claude-access-rotated"]);
    assert!(matches!(
        login_state(&dir, LoginFile::AnthropicClaude),
        LoginState::Claude { revision: 6, .. }
    ));
}

#[test]
fn claude_manual_and_browser_pkce_flows_complete_against_mock_issuer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            std::thread::spawn(move || {
                let (method, path, headers, body) = read_http_request(&stream);
                match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/oauth/token") => {
                        let req: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or_default();
                        assert_eq!(req["grant_type"], "authorization_code");
                        write_json_response(
                            stream,
                            "200 OK",
                            &[],
                            &serde_json::json!({
                                "access_token": "claude-access-from-login",
                                "refresh_token": "claude-refresh-from-login",
                                "expires_in": 3600,
                                "scope": "user:profile user:inference",
                            }),
                        );
                    }
                    ("GET", "/api/oauth/profile") => {
                        assert_eq!(
                            headers.get("authorization").map(String::as_str),
                            Some("Bearer claude-access-from-login")
                        );
                        assert!(!headers.contains_key("anthropic-beta"));
                        write_json_response(
                            stream,
                            "200 OK",
                            &[],
                            &serde_json::json!({
                                "account": {"uuid": "acct-claude-login"},
                                "organization": {"uuid": "org-claude-login"},
                            }),
                        );
                    }
                    _ => write_json_response(stream, "404 Not Found", &[], &serde_json::json!({})),
                }
            });
        }
    });

    let endpoints = ClaudeEndpoints {
        authorize_url: format!("{base_url}/oauth/authorize"),
        token_url: format!("{base_url}/v1/oauth/token"),
        profile_url: format!("{base_url}/api/oauth/profile"),
        ..ClaudeEndpoints::default()
    };

    // Manual `code#state` flow.
    let (_h1, dir1) = logins();
    let captured_state = Arc::new(Mutex::new(String::new()));
    let cs = Arc::clone(&captured_state);
    let acct1 = on_own_runtime(login_claude_manual_on(
        &dir1,
        &endpoints,
        |url| {
            let parsed = reqwest::Url::parse(url).unwrap();
            let state = parsed
                .query_pairs()
                .find(|(k, _)| k == "state")
                .unwrap()
                .1
                .into_owned();
            *cs.lock().unwrap() = state;
        },
        async { Ok(format!("manual-code-1#{}", captured_state.lock().unwrap())) },
    ))
    .unwrap();
    assert_eq!(acct1.account_id, "acct-claude-login");
    assert_eq!(acct1.organization_id, "org-claude-login");

    // Loopback browser callback flow.
    let (_h2, dir2) = logins();
    let acct2 = on_own_runtime(login_claude_browser_on(&dir2, &endpoints, |url| {
        let parsed = reqwest::Url::parse(url).unwrap();
        let params: BTreeMap<_, _> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let redirect = params["redirect_uri"].clone();
        let state = params["state"].clone();
        std::thread::spawn(move || {
            let u = reqwest::Url::parse(&redirect).unwrap();
            let mut conn =
                std::net::TcpStream::connect(format!("127.0.0.1:{}", u.port().unwrap())).unwrap();
            let req = format!(
                "GET /callback?code=browser-code-2&state={state} HTTP/1.1\r\nHost: \
                 localhost\r\nConnection: close\r\n\r\n"
            );
            conn.write_all(req.as_bytes()).unwrap();
            let mut reply = String::new();
            let _ = conn.read_to_string(&mut reply);
            assert!(reply.contains("200 OK"), "{reply}");
        });
    }))
    .unwrap();
    assert_eq!(acct2.account_id, "acct-claude-login");
    assert_eq!(acct2.organization_id, "org-claude-login");
}

// ── 7. DPoP ES256 (`ring`) + Google Antigravity + Google AI Plan ────────────

#[test]
fn dpop_es256_sign_and_verify_with_ring_and_legacy_32_byte_scalar() {
    // 1. Fresh keypair generated via `ring`: sign and verify ES256 DPoP JWT.
    let generated = DpopKey::generate().unwrap();
    let proof = generated
        .sign_proof(
            "POST",
            "https://oauth2.googleapis.com/token",
            "jti-test-1",
            Some("nonce-abc"),
            1_800_000_000,
        )
        .unwrap();
    let verified = verify_dpop_proof(&proof).unwrap();
    assert_eq!(verified.htm, "POST");
    assert_eq!(verified.htu, "https://oauth2.googleapis.com/token");
    assert_eq!(verified.jti, "jti-test-1");
    assert_eq!(verified.nonce.as_deref(), Some("nonce-abc"));
    assert_eq!(verified.iat, 1_800_000_000);
    assert_eq!(
        verified.public_key_uncompressed,
        *generated.public_key_uncompressed()
    );

    // Tampered payload MUST fail signature verification.
    let mut segments: Vec<&str> = proof.split('.').collect();
    let tampered_payload = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "htm": "GET",
            "htu": "https://oauth2.googleapis.com/token",
            "iat": 1_800_000_000_u64,
            "jti": "jti-test-1"
        })
        .to_string(),
    );
    segments[1] = &tampered_payload;
    assert!(verify_dpop_proof(&segments.join(".")).is_err());

    // 2. Cross-check our pure-Rust P-256 scalar -> PKCS#8 promotion against `ring` itself!
    // Extract the 32-byte raw scalar from `ring`'s generated PKCS#8 (offset 36..68).
    let scalar: [u8; 32] = generated.pkcs8_bytes()[36..68].try_into().unwrap();
    let promoted = wrap_raw_p256_scalar_to_pkcs8(&scalar).unwrap();
    assert_eq!(
        promoted.as_slice(),
        generated.pkcs8_bytes(),
        "promoted PKCS#8 from raw 32-byte scalar must match ring's PKCS#8 byte-for-byte"
    );

    // 3. Legacy 32-byte scalar `[1u8; 32]` (exact shape written by legacy tests/files) loads and signs cleanly!
    let legacy_encoded = URL_SAFE_NO_PAD.encode([1_u8; 32]);
    let legacy_key = DpopKey::from_encoded(&legacy_encoded).unwrap();
    let legacy_proof = legacy_key
        .sign_proof(
            "POST",
            "https://oauth2.googleapis.com/token",
            "jti-legacy",
            None,
            1_800_000_001,
        )
        .unwrap();
    let legacy_verified = verify_dpop_proof(&legacy_proof).unwrap();
    assert_eq!(legacy_verified.jti, "jti-legacy");
    assert_eq!(
        legacy_verified.public_key_uncompressed,
        *legacy_key.public_key_uncompressed()
    );

    // Out-of-range scalar (all zeros) is refused.
    let zero_encoded = URL_SAFE_NO_PAD.encode([0_u8; 32]);
    assert!(DpopKey::from_encoded(&zero_encoded).is_err());
}

#[test]
fn google_logins_select_by_provider_scrub_and_logout_cleanly() {
    let (_home, dir) = logins();
    let exp_s = now_u64_secs() + 3_600;

    let ag_token = "ya29.mock-antigravity-access-token";
    seed_google_antigravity(&dir, ag_token, "1//mock-ag-refresh", exp_s);

    let plan_token = "ya29.mock-ai-plan-access-token";
    seed_google_ai_plan_legacy_scalar(&dir, plan_token, "1//mock-plan-refresh", exp_s);

    let api_key = "mock-gemini-key-12345";
    store_api_key(&dir, LoginFile::GoogleApiKey, api_key).unwrap();
    store_api_key(&dir, LoginFile::OpenAiApiKey, "sk-keep-openai").unwrap();

    assert_eq!(
        login_state(&dir, LoginFile::GoogleAntigravity),
        LoginState::GoogleAntigravity {
            project: "proj-antigravity-owner".into(),
            access_expires_at_s: exp_s,
            refresh_token: true,
        }
    );
    assert_eq!(
        login_state(&dir, LoginFile::GoogleAiPlan),
        LoginState::GoogleAiPlan {
            client_id: "google-ai-plan-client.apps.googleusercontent.com".into(),
            access_expires_at_s: exp_s,
            refresh_token: true,
        }
    );

    let loaded_ag = load_for_provider(
        &dir,
        AdapterKind::NanocodeAntigravity,
        CredentialMode::Subscription,
        None,
        &Issuer::default(),
    )
    .unwrap();
    assert!(matches!(
        loaded_ag.auth,
        WorkerAuth::GoogleAntigravityOAuth {
            project_id: Some(ref p),
            ..
        } if p == "proj-antigravity-owner"
    ));
    assert_eq!(loaded_ag.scrub, vec![ag_token.to_owned()]);

    let loaded_plan = load_for_provider(
        &dir,
        AdapterKind::NanocodeAntigravity,
        CredentialMode::Subscription,
        Some(&AgentProviderConfig::GoogleAiPlan { base_url: None }),
        &Issuer::default(),
    )
    .unwrap();
    assert!(matches!(
        loaded_plan.auth,
        WorkerAuth::GoogleAiPlanOAuth {
            ref dpop_key_pkcs8,
            ..
        } if dpop_key_pkcs8.len() == 138
    ));
    assert_eq!(loaded_plan.scrub, vec![plan_token.to_owned()]);
    // Proof generation works straight off `WorkerAuth::GoogleAiPlanOAuth`!
    let dpop_jwt = loaded_plan
        .auth
        .dpop_proof_for_url("POST", "https://oauth2.googleapis.com/token", Some("n1"))
        .unwrap()
        .unwrap();
    assert_eq!(
        verify_dpop_proof(&dpop_jwt).unwrap().nonce.as_deref(),
        Some("n1")
    );

    let loaded_key = load_for_provider(
        &dir,
        AdapterKind::NanocodeAntigravity,
        CredentialMode::ApiKey,
        None,
        &Issuer::default(),
    )
    .unwrap();
    assert!(matches!(
        loaded_key.auth,
        WorkerAuth::GoogleApiKey(ref k) if k == api_key
    ));
    assert_eq!(loaded_key.scrub, vec![api_key.to_owned()]);

    let removed = logout(&dir, LoginProvider::Google).unwrap();
    assert_eq!(
        removed.files,
        vec![
            LoginFile::GoogleAntigravity,
            LoginFile::GoogleAiPlan,
            LoginFile::GoogleApiKey,
        ]
    );
    assert_eq!(
        login_state(&dir, LoginFile::OpenAiApiKey),
        LoginState::ApiKey
    );
}

#[test]
fn google_antigravity_and_ai_plan_refresh_serialize_and_verify_dpop_nonce_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let ag_hits = Arc::new(Mutex::new(0_usize));
    let plan_hits = Arc::new(Mutex::new(0_usize));
    let ag_clone = Arc::clone(&ag_hits);
    let plan_clone = Arc::clone(&plan_hits);
    let token_url = format!("{base_url}/token");
    let expected_htu = token_url.clone();

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let (ag_c, pl_c, htu) = (
                Arc::clone(&ag_clone),
                Arc::clone(&plan_clone),
                expected_htu.clone(),
            );
            std::thread::spawn(move || {
                let (method, path, headers, body) = read_http_request(&stream);
                assert_eq!((method.as_str(), path.as_str()), ("POST", "/token"));
                let form = form_decode(&body);
                if let Some(dpop_hdr) = headers.get("dpop") {
                    // Verify real ES256 DPoP signature via `ring`!
                    let verified = verify_dpop_proof(dpop_hdr).expect("valid ES256 DPoP proof");
                    assert_eq!(verified.htm, "POST");
                    assert_eq!(verified.htu, htu);
                    let mut count = pl_c.lock().unwrap();
                    *count += 1;
                    if verified.nonce.as_deref() != Some("server-nonce-42") {
                        drop(count);
                        write_json_response(
                            stream,
                            "400 Bad Request",
                            &[("DPoP-Nonce", "server-nonce-42")],
                            &serde_json::json!({"error": "use_dpop_nonce"}),
                        );
                        return;
                    }
                    drop(count);
                    write_json_response(
                        stream,
                        "200 OK",
                        &[("DPoP-Nonce", "server-nonce-43")],
                        &serde_json::json!({
                            "access_token": "ya29.plan-rotated",
                            "refresh_token": "1//plan-rt-2",
                            "expires_in": 3600,
                        }),
                    );
                } else {
                    std::thread::sleep(Duration::from_millis(200));
                    let mut count = ag_c.lock().unwrap();
                    *count += 1;
                    assert_eq!(form["grant_type"], "refresh_token");
                    assert_eq!(form["refresh_token"], "1//ag-rt-0");
                    drop(count);
                    write_json_response(
                        stream,
                        "200 OK",
                        &[],
                        &serde_json::json!({
                            "access_token": "ya29.ag-rotated",
                            "refresh_token": "1//ag-rt-1",
                            "expires_in": 3600,
                        }),
                    );
                }
            });
        }
    });

    let (_home, dir) = logins();
    let expired_s = now_u64_secs().saturating_sub(60);

    // Concurrent Antigravity refreshes coalesce onto 1 HTTP refresh.
    seed_google_antigravity(&dir, "ya29.ag-stale", "1//ag-rt-0", expired_s);
    let ag_path = LoginFile::GoogleAntigravity.path(&dir);
    let ag_cfg = GoogleAntigravityConfig {
        token_url: token_url.clone(),
        ..GoogleAntigravityConfig::default()
    };
    let barrier = std::sync::Barrier::new(2);
    let ag_tokens = std::thread::scope(|scope| {
        let handles = [0, 1].map(|_| {
            let p = ag_path.clone();
            let c = ag_cfg.clone();
            let b = &barrier;
            scope.spawn(move || {
                b.wait();
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                on_own_runtime(resolve_google_antigravity_token(
                    &p, &c, &lock, LOCK_WAIT, None,
                ))
                .unwrap()
                .access_token
            })
        });
        handles.map(|h| h.join().unwrap())
    });
    assert_eq!(*ag_hits.lock().unwrap(), 1);
    assert_eq!(ag_tokens, ["ya29.ag-rotated", "ya29.ag-rotated"]);

    // Google AI Plan refresh with DPoP ES256 + `use_dpop_nonce` retry + nonce persistence.
    seed_google_ai_plan_legacy_scalar(&dir, "ya29.plan-stale", "1//plan-rt-0", expired_s);
    let plan_path = LoginFile::GoogleAiPlan.path(&dir);
    let plan_ep = GoogleAiPlanEndpoints {
        token_url,
        ..GoogleAiPlanEndpoints::default()
    };
    let plan_lock = Arc::new(tokio::sync::Mutex::new(()));
    let snap = on_own_runtime(resolve_google_ai_plan_token(
        &plan_path, &plan_ep, &plan_lock, LOCK_WAIT, None,
    ))
    .unwrap();
    assert_eq!(snap.access_token, "ya29.plan-rotated");
    assert_eq!(snap.dpop_nonce.as_deref(), Some("server-nonce-43"));
    assert_eq!(
        *plan_hits.lock().unwrap(),
        2,
        "initial attempt + nonce retry"
    );
    // Persisted file keeps updated token and nonce.
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&plan_path).unwrap()).unwrap();
    assert_eq!(saved["access_token"], "ya29.plan-rotated");
    assert_eq!(saved["dpop_nonce"], "server-nonce-43");
}

// ── 8. Live `--check` (`CheckHosts`, `check_login`, `check_all`) ────────────

#[derive(Clone, Debug)]
struct CheckSeen {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
}

struct MockLoginCheck {
    url: String,
    state: Arc<Mutex<CheckMockState>>,
}

struct CheckMockState {
    api_key: String,
    account: String,
    access: Vec<String>,
    refresh: String,
    serial: usize,
    seen: Vec<CheckSeen>,
}

impl MockLoginCheck {
    fn start(api_key: &str, account: &str, access: &[String], refresh: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(CheckMockState {
            api_key: api_key.to_owned(),
            account: account.to_owned(),
            access: access.to_vec(),
            refresh: refresh.to_owned(),
            serial: 0,
            seen: Vec::new(),
        }));
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let st = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let (method, path, headers, body) = read_http_request(&stream);
                    let mut guard = st.lock().unwrap();
                    guard.seen.push(CheckSeen {
                        method: method.clone(),
                        path: path.clone(),
                        headers: headers.clone(),
                    });
                    let bearer = headers
                        .get("authorization")
                        .and_then(|v| v.strip_prefix("Bearer "))
                        .unwrap_or_default()
                        .to_owned();
                    let (status, answer) = match (method.as_str(), path.as_str()) {
                        ("GET", "/v1/models") => {
                            let openai = bearer == guard.api_key;
                            let anthropic = headers.get("x-api-key") == Some(&guard.api_key)
                                && headers.contains_key("anthropic-version");
                            if openai || anthropic {
                                ("200 OK", serde_json::json!({"data": []}))
                            } else {
                                ("401 Unauthorized", serde_json::json!({"error": "invalid"}))
                            }
                        }
                        ("GET", "/backend-api/wham/usage") => {
                            if guard.access.contains(&bearer)
                                && headers.get("chatgpt-account-id") == Some(&guard.account)
                            {
                                ("200 OK", serde_json::json!({}))
                            } else {
                                ("401 Unauthorized", serde_json::json!({"detail": "nope"}))
                            }
                        }
                        ("GET", "/api/oauth/profile") => {
                            if guard.access.contains(&bearer)
                                && !headers.contains_key("anthropic-beta")
                            {
                                (
                                    "200 OK",
                                    serde_json::json!({
                                        "account": {"uuid": guard.account},
                                        "organization": {"uuid": "org-owner"}
                                    }),
                                )
                            } else {
                                ("401 Unauthorized", serde_json::json!({"error": "unauth"}))
                            }
                        }
                        ("GET", "/v1beta/models") => {
                            if headers.get("x-goog-api-key") == Some(&guard.api_key) {
                                ("200 OK", serde_json::json!({"models": []}))
                            } else {
                                ("401 Unauthorized", serde_json::json!({"error": "unauth"}))
                            }
                        }
                        ("GET", "/oauth2/v3/userinfo") => {
                            if guard.access.contains(&bearer) {
                                ("200 OK", serde_json::json!({"sub": guard.account}))
                            } else {
                                ("401 Unauthorized", serde_json::json!({"error": "invalid"}))
                            }
                        }
                        ("POST", "/oauth/token") => {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).unwrap_or_default();
                            if req["grant_type"] != "refresh_token"
                                || req["refresh_token"] != guard.refresh
                            {
                                ("401 Unauthorized", serde_json::json!({"error": "reused"}))
                            } else {
                                guard.serial += 1;
                                guard.refresh = format!("rt-{}", guard.serial);
                                let minted = chatgpt_token(
                                    &guard.account,
                                    now_secs_i64() + 3_600,
                                    guard.serial,
                                );
                                guard.access.push(minted.clone());
                                (
                                    "200 OK",
                                    serde_json::json!({
                                        "access_token": minted,
                                        "refresh_token": guard.refresh,
                                        "id_token": jwt(&serde_json::json!({
                                            "https://api.openai.com/auth": {
                                                "chatgpt_account_id": guard.account
                                            }
                                        })),
                                    }),
                                )
                            }
                        }
                        _ => ("404 Not Found", serde_json::json!({"error": "not_found"})),
                    };
                    drop(guard);
                    write_json_response(stream, status, &[], &answer);
                });
            }
        });
        Self { url, state }
    }

    fn seen(&self) -> Vec<CheckSeen> {
        self.state.lock().unwrap().seen.clone()
    }

    fn minted(&self) -> usize {
        self.state.lock().unwrap().serial
    }
}

struct DeadUrl {
    url: String,
    _held: tokio::net::TcpSocket,
}

impl DeadUrl {
    fn bind() -> Self {
        let held = tokio::net::TcpSocket::new_v4().unwrap();
        held.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let addr = held.local_addr().unwrap();
        Self {
            url: format!("http://{addr}"),
            _held: held,
        }
    }
}

#[test]
fn a_stored_login_its_provider_accepts_checks_ok() {
    let (_home, dir) = logins();
    let access = chatgpt_token("acct-owner", now_secs_i64() + 3_600, 0);
    let mock = MockLoginCheck::start(
        "mock-provider-key-1",
        "acct-owner",
        std::slice::from_ref(&access),
        "rt-0",
    );
    let hosts = CheckHosts::local_for_test(&mock.url);
    assert!(
        check_all(&dir, &hosts)
            .iter()
            .all(|(_, c)| *c == LoginCheck::Absent)
    );
    assert!(mock.seen().is_empty());

    let claude_exp = now_u64_ms() + 3_600_000;
    let google_exp = now_u64_secs() + 3_600;
    seed_chatgpt(&dir, &access, "rt-0", "acct-owner");
    store_api_key(&dir, LoginFile::OpenAiApiKey, "mock-provider-key-1").unwrap();
    seed_claude(&dir, &access, "rt-claude-0", claude_exp, 1);
    store_api_key(&dir, LoginFile::AnthropicApiKey, "mock-provider-key-1").unwrap();
    seed_google_antigravity(&dir, &access, "rt-ag-0", google_exp);
    seed_google_ai_plan_legacy_scalar(&dir, &access, "rt-plan-0", google_exp);
    store_api_key(&dir, LoginFile::GoogleApiKey, "mock-provider-key-1").unwrap();

    let before = std::fs::read(LoginFile::OpenAiChatGpt.path(&dir)).unwrap();
    let results = check_all(&dir, &hosts);
    for (file, verdict) in &results {
        assert_eq!(verdict.label(), "ok", "{file:?}: {verdict:?}");
    }
    let seen = mock.seen();
    assert_eq!(seen.len(), 7, "{seen:?}");
    assert_eq!(seen[0].path, "/backend-api/wham/usage");
    assert_eq!(seen[0].headers["chatgpt-account-id"], "acct-owner");
    assert_eq!(seen[1].path, "/v1/models");
    assert_eq!(
        seen[1].headers["authorization"],
        "Bearer mock-provider-key-1"
    );
    assert_eq!(seen[2].path, "/api/oauth/profile");
    assert!(!seen[2].headers.contains_key("anthropic-beta"));
    assert_eq!(seen[3].path, "/v1/models");
    assert_eq!(seen[3].headers["x-api-key"], "mock-provider-key-1");
    assert_eq!(seen[3].headers["anthropic-version"], ANTHROPIC_VERSION);
    assert_eq!(seen[4].path, "/oauth2/v3/userinfo");
    assert_eq!(seen[5].path, "/oauth2/v3/userinfo");
    assert_eq!(seen[6].path, "/v1beta/models");
    assert_eq!(seen[6].headers["x-goog-api-key"], "mock-provider-key-1");
    assert_eq!(mock.minted(), 0);
    assert_eq!(
        std::fs::read(LoginFile::OpenAiChatGpt.path(&dir)).unwrap(),
        before
    );
}

#[test]
fn a_stored_login_its_provider_answers_401_checks_refused() {
    let (_home, dir) = logins();
    let access = chatgpt_token("acct-owner", now_secs_i64() + 3_600, 0);
    let mock = MockLoginCheck::start("mock-accepted-key", "acct-owner", &[], "rt-0");
    let claude_exp = now_u64_ms() + 3_600_000;
    let google_exp = now_u64_secs() + 3_600;
    seed_chatgpt(&dir, &access, "rt-0", "acct-owner");
    store_api_key(&dir, LoginFile::OpenAiApiKey, "mock-revoked-1").unwrap();
    seed_claude(&dir, &access, "rt-claude-0", claude_exp, 1);
    store_api_key(&dir, LoginFile::AnthropicApiKey, "mock-revoked-2").unwrap();
    seed_google_antigravity(&dir, &access, "rt-ag-0", google_exp);
    seed_google_ai_plan_legacy_scalar(&dir, &access, "rt-plan-0", google_exp);
    store_api_key(&dir, LoginFile::GoogleApiKey, "mock-revoked-3").unwrap();

    for (file, check) in check_all(&dir, &CheckHosts::local_for_test(&mock.url)) {
        let LoginCheck::Refused(detail) = check else {
            panic!("{file:?}: {check:?}");
        };
        assert!(detail.contains("HTTP 401"), "{detail}");
        assert!(detail.contains(file.login_command()), "{detail}");
    }
    assert_eq!(mock.seen().len(), 7);
    assert_eq!(mock.minted(), 0);
}

#[test]
fn an_expired_chatgpt_login_is_refreshed_then_checked() {
    let (_home, dir) = logins();
    let stale = chatgpt_token("acct-owner", now_secs_i64() - 60, 0);
    let mock = MockLoginCheck::start("mock-key", "acct-owner", &[], "rt-0");
    let hosts = CheckHosts::local_for_test(&mock.url);
    seed_chatgpt(&dir, &stale, "rt-0", "acct-owner");

    let check = check_login(&dir, LoginFile::OpenAiChatGpt, &hosts);
    let LoginCheck::Ok(detail) = &check else {
        panic!("{check:?}");
    };
    assert!(detail.contains("refreshed first"), "{detail}");
    assert_eq!(mock.minted(), 1);
    let snap = read_chatgpt_store(&LoginFile::OpenAiChatGpt.path(&dir)).unwrap();
    let cred = snap.state.credential.unwrap();
    assert_eq!(snap.revision, 2);
    assert_eq!(cred.refresh_token, "rt-1");
    assert_ne!(cred.access_token, stale);

    // Expired login whose refresh fails checks `expired` and never issues a GET read.
    let (_home2, other) = logins();
    seed_chatgpt(&other, &stale, "rt-stale", "acct-owner");
    let check2 = check_login(&other, LoginFile::OpenAiChatGpt, &hosts);
    assert_eq!(check2.label(), "expired", "{check2:?}");
    assert_eq!(mock.seen().iter().filter(|s| s.method == "GET").count(), 1);
}

#[test]
fn an_unreachable_provider_checks_unchecked_and_offline_refused_makes_no_read() {
    let (_home, dir) = logins();
    let dead = DeadUrl::bind();
    let hosts = CheckHosts::local_for_test(&dead.url);
    let claude_exp = now_u64_ms() + 3_600_000;
    let google_exp = now_u64_secs() + 3_600;
    seed_chatgpt(
        &dir,
        &chatgpt_token("acct-owner", now_secs_i64() + 3_600, 0),
        "rt-0",
        "acct-owner",
    );
    store_api_key(&dir, LoginFile::OpenAiApiKey, "mock-key").unwrap();
    seed_claude(&dir, "claude-tok", "rt-claude", claude_exp, 1);
    store_api_key(&dir, LoginFile::AnthropicApiKey, "mock-key").unwrap();
    seed_google_antigravity(&dir, "ag-tok", "rt-ag", google_exp);
    seed_google_ai_plan_legacy_scalar(&dir, "plan-tok", "rt-plan", google_exp);
    store_api_key(&dir, LoginFile::GoogleApiKey, "mock-key").unwrap();

    for (file, check) in check_all(&dir, &hosts) {
        let LoginCheck::Unchecked(detail) = &check else {
            panic!("{file:?}: {check:?}");
        };
        assert!(detail.contains("could not be reached"), "{detail}");
    }

    // Insecure 0644 files refuse offline with zero network traffic.
    let access = chatgpt_token("acct-owner", now_secs_i64() + 3_600, 0);
    let mock = MockLoginCheck::start(
        "mock-key",
        "acct-owner",
        std::slice::from_ref(&access),
        "rt-0",
    );
    let live_hosts = CheckHosts::local_for_test(&mock.url);
    for file in LoginFile::ALL {
        set_mode(&file.path(&dir), 0o644);
        assert_eq!(
            check_login(&dir, file, &live_hosts).label(),
            "refused",
            "{file:?}"
        );
    }
    assert!(mock.seen().is_empty());
}

// ── 9. WorkerAuth & GatewayAuthConfig redaction + signing ───────────────────

struct DummyRefiller;

#[async_trait::async_trait]
impl SliceRefillRequester for DummyRefiller {
    async fn request_refill(&self, _slice_id: &str, _attempt_id: &str) -> GatewayRefillOutcome {
        GatewayRefillOutcome::Refilled {
            added_tokens: 1000,
            added_cost_micros: 500,
        }
    }
}

#[test]
fn worker_auth_and_gateway_config_redact_all_secrets_in_debug() {
    let secret = "super-secret-value-never-debug-printed-98765";
    let cf = kata_gateway_contract::CfAccessAuth::new("cf-id-public", secret).unwrap();
    let signing_key = kata_crypto::SigningKey::from_seed([0x11_u8; 32]);
    let gw_cfg = GatewayAuthConfig {
        base_url: "https://gw.example.test".to_owned(),
        slice_id: "slice-1".to_owned(),
        attempt_id: "att-1".to_owned(),
        node_incarnation: 7,
        login_mode: kata_gateway_contract::LoginMode::ApiKey,
        node_signing_key: signing_key,
        refill_requester: Some(Arc::new(DummyRefiller)),
        cf_access: Some(cf),
        use_websocket: false,
    };

    assert!(!format!("{gw_cfg:?}").contains(secret));
    assert!(format!("{gw_cfg:?}").contains("<redacted>"));

    let (_home, dir) = logins();
    let dpop = DpopKey::generate().unwrap();
    let variants = vec![
        WorkerAuth::gateway(gw_cfg),
        WorkerAuth::OpenAiApiKey(secret.to_owned()),
        WorkerAuth::AnthropicApiKey(secret.to_owned()),
        WorkerAuth::GoogleApiKey(secret.to_owned()),
        WorkerAuth::ChatGptOAuth {
            access_token: secret.to_owned(),
            account_id: Some("acct-1".to_owned()),
            fedramp: false,
            refresh_handle: ChatGptRefreshHandle::new(
                LoginFile::OpenAiChatGpt.path(&dir),
                Issuer::default(),
                secret,
            ),
        },
        WorkerAuth::ClaudeOAuth {
            access_token: secret.to_owned(),
            refresh_handle: ClaudeRefreshHandle::new(
                LoginFile::AnthropicClaude.path(&dir),
                ClaudeEndpoints::default(),
                secret,
            ),
        },
        WorkerAuth::GoogleAntigravityOAuth {
            access_token: secret.to_owned(),
            project_id: Some("proj-1".to_owned()),
            refresh_handle: GoogleAntigravityRefreshHandle::new(
                LoginFile::GoogleAntigravity.path(&dir),
                GoogleAntigravityConfig::default(),
                secret,
            ),
        },
        WorkerAuth::GoogleAiPlanOAuth {
            access_token: secret.to_owned(),
            dpop_key_pkcs8: dpop.pkcs8_bytes().to_vec(),
            refresh_handle: GoogleAiPlanRefreshHandle::new(
                LoginFile::GoogleAiPlan.path(&dir),
                GoogleAiPlanEndpoints::default(),
                secret,
            ),
        },
    ];

    for variant in &variants {
        let dbg = format!("{variant:?}");
        assert!(!dbg.contains(secret), "secret leaked in Debug: {dbg}");
        assert!(
            dbg.contains("<redacted>"),
            "missing redaction marker: {dbg}"
        );
        assert!(
            variant.scrub_values().contains(&secret.to_owned()),
            "scrub_values must include secret for {dbg}"
        );
    }
}

#[test]
fn gateway_auth_signing_and_cf_access_headers_apply_cleanly() {
    let signing_key = kata_crypto::SigningKey::from_seed([0x11_u8; 32]);
    let expected_pubkey = hex::encode(signing_key.verifying_key().to_bytes());
    let cf = kata_gateway_contract::CfAccessAuth::new("cf-client-id", "cf-client-secret").unwrap();
    let cfg = GatewayAuthConfig {
        base_url: "https://gw.example.test".to_owned(),
        slice_id: "slice-42".to_owned(),
        attempt_id: "attempt-99".to_owned(),
        node_incarnation: 3,
        login_mode: kata_gateway_contract::LoginMode::ClaudeOAuth,
        node_signing_key: signing_key,
        refill_requester: None,
        cf_access: Some(cf),
        use_websocket: true,
    };
    // CF Access disables WebSocket upgrade.
    assert!(!cfg.wants_websocket());
    let ws_bearer = cfg.sign_ws_upgrade_bearer(1_700_000_000_000);
    assert!(ws_bearer.starts_with(kata_gateway_contract::GATEWAY_WS_BEARER_PREFIX));

    let auth = WorkerAuth::gateway(cfg);
    assert!(auth.matches_adapter(AdapterKind::NanocodeOpenai));
    assert!(auth.matches_adapter(AdapterKind::NanocodeAnthropic));
    assert!(auth.matches_adapter(AdapterKind::NanocodeAntigravity));

    let resolved = auth
        .resolve_gateway_http_auth("/v1/messages", b"{\"hello\":true}", 1_700_000_000_000)
        .unwrap();
    let dbg = format!("{resolved:?}");
    assert!(!dbg.contains("cf-client-secret"), "{dbg}");

    let mut map = reqwest::header::HeaderMap::new();
    resolved.apply_headers(&mut map).unwrap();
    assert_eq!(
        map[kata_gateway_contract::HEADER_NODE_PUBKEY],
        expected_pubkey.as_str()
    );
    assert_eq!(map[kata_gateway_contract::HEADER_SLICE_ID], "slice-42");
    assert_eq!(map[kata_gateway_contract::HEADER_ATTEMPT_ID], "attempt-99");
    assert_eq!(
        map[kata_gateway_contract::HEADER_LOGIN_MODE],
        "claude_oauth"
    );
    assert_eq!(
        map[kata_gateway_contract::HEADER_CF_ACCESS_CLIENT_ID],
        "cf-client-id"
    );
    assert_eq!(
        map[kata_gateway_contract::HEADER_CF_ACCESS_CLIENT_SECRET],
        "cf-client-secret"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn refresh_handle_refuses_midflight_permission_drift_and_symlink_lockfile() {
    use std::os::unix::fs::symlink;

    let (_tmp, dir) = logins();
    let expired = access_token("acct-drift", now_secs_i64() - 60);
    commit_chatgpt_seed(
        &dir,
        expired.clone(),
        "rt-drift".to_owned(),
        "acct-drift".to_owned(),
        false,
    )
    .await
    .unwrap();
    let path = LoginFile::OpenAiChatGpt.path(&dir);

    // 1. Mid-flight permission drift (0644) must refuse before any read or issuer call.
    set_mode(&path, 0o644);
    let issuer = Issuer::local_for_test("http://127.0.0.1:9");
    let handle = ChatGptRefreshHandle::new(path.clone(), issuer, &expired);
    let err = handle.resolve().await.unwrap_err();
    assert!(
        matches!(err, KataLoginError::Insecure { .. }),
        "expected Insecure on 0644 drift, got {err:?}"
    );

    // 2. Restore 0600, replace `.lock` with a symlink -> `O_NOFOLLOW` must refuse as Insecure.
    set_mode(&path, 0o600);
    let lock = lock_path_for(&path);
    let _ = std::fs::remove_file(&lock);
    let decoy = dir.join("decoy-target");
    std::fs::write(&decoy, b"decoy").unwrap();
    symlink(&decoy, &lock).unwrap();
    let err = handle.resolve().await.unwrap_err();
    assert!(
        matches!(err, KataLoginError::Insecure { .. }),
        "expected Insecure refusal on symlink lockfile, got {err:?}"
    );

    // 3. Replace `.lock` with a group-readable regular file (0644) -> fstat must refuse as Insecure.
    std::fs::remove_file(&lock).unwrap();
    std::fs::write(&lock, b"").unwrap();
    set_mode(&lock, 0o644);
    let err = handle.resolve().await.unwrap_err();
    assert!(
        matches!(err, KataLoginError::Insecure { .. }),
        "expected Insecure refusal on 0644 lockfile, got {err:?}"
    );

    // 4. `commit_chatgpt_seed` refuses an existing insecure (0644) login file before reading prev_rev.
    set_mode(&lock, 0o600);
    set_mode(&path, 0o644);
    let err = commit_chatgpt_seed(
        &dir,
        expired.clone(),
        "rt-new".to_owned(),
        "acct-drift".to_owned(),
        false,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, KataLoginError::Insecure { .. }),
        "expected Insecure refusal on commit over 0644 login file, got {err:?}"
    );

    // 5. `logout` refuses an insecure (0755) logins directory fail-closed.
    set_mode(&path, 0o600);
    set_mode(&dir, 0o755);
    let err = logout(&dir, LoginProvider::Openai).unwrap_err();
    assert!(
        matches!(err, KataLoginError::Insecure { .. }),
        "expected Insecure refusal on logout in 0755 logins_dir, got {err:?}"
    );
    set_mode(&dir, 0o700);
}

#[tokio::test]
async fn chatgpt_409_supersede_adopts_concurrently_updated_disk_state() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (_tmp, dir) = logins();
    let expired = access_token("acct-409", now_secs_i64() - 60);
    let fresh = access_token("acct-409", now_secs_i64() + 3_600);
    commit_chatgpt_seed(
        &dir,
        expired.clone(),
        "rt-old".to_owned(),
        "acct-409".to_owned(),
        false,
    )
    .await
    .unwrap();
    let path = LoginFile::OpenAiChatGpt.path(&dir);

    // Mock issuer that simulates an unlocked external writer updating disk before returning 409.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let path_for_srv = path.clone();
    let fresh_for_srv = fresh.clone();
    let server = tokio::spawn(async move {
        // Request 1: external writer rotates disk, then issuer replies 409 kata_refresh_superseded.
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 4096];
        let _ = stream.read(&mut buf).await.unwrap();
        let updated = PersistedChatGptState {
            credential: Some(ChatGptCredentialRecord {
                access_token: fresh_for_srv,
                refresh_token: "rt-external-new".to_owned(),
                account_id: "acct-409".to_owned(),
                fedramp: false,
                generation: 7,
                expires_at: None,
            }),
            pending: None,
        };
        let bytes = encode_chatgpt_store(&path_for_srv, 9, &updated).unwrap();
        write_owner_only(&path_for_srv, &bytes).unwrap();
        let body = r#"{"error":"kata_refresh_superseded"}"#;
        let resp = format!(
            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await.unwrap();

        // Request 2: issuer returns 409 WITHOUT any disk advancement -> caller must refuse.
        let (mut stream2, _) = listener.accept().await.unwrap();
        let _ = stream2.read(&mut buf).await.unwrap();
        stream2.write_all(resp.as_bytes()).await.unwrap();
    });

    let issuer_url = format!("http://{addr}");
    let issuer = Issuer::local_for_test(&issuer_url);
    let handle = ChatGptRefreshHandle::new(path.clone(), issuer, &expired);

    // First resolve hits 409, re-reads disk, and adopts the newly committed credential cleanly.
    let adopted = handle.resolve().await.unwrap();
    assert_eq!(adopted.access_token, fresh);
    assert_eq!(adopted.revision, 9);
    assert_eq!(adopted.generation, 7);

    // Second case: seed an expired token where disk does NOT advance on 409 -> must refuse!
    commit_chatgpt_seed(
        &dir,
        expired.clone(),
        "rt-stuck".to_owned(),
        "acct-409".to_owned(),
        false,
    )
    .await
    .unwrap();
    let err = handle.resolve().await.unwrap_err();
    assert!(
        matches!(err, KataLoginError::Expired { .. }),
        "expected Expired refusal when 409 has no newer disk state, got {err:?}"
    );
    server.await.unwrap();
}

#[test]
fn claude_default_binding_matches_nanocode_subscription_config_hash() {
    // Must match `nanocode_backend_claude::subscription::ClaudeSubscription::new`
    // struct field declaration order byte-for-byte.
    assert_eq!(
        ClaudeEndpoints::default().default_binding(),
        "VRaMPVzLo8ZuzmpeFENCOPBz_-s6XHPye6-AwLFu2rw"
    );
}

#[tokio::test]
async fn google_ai_plan_browser_and_manual_logins_persist_32_byte_raw_dpop_scalar() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn run_mock_plan_token_server(
        listener: tokio::net::TcpListener,
        expected_nonce: Arc<Mutex<String>>,
        seen_pubkeys: Arc<Mutex<Vec<[u8; 65]>>>,
        token_url: String,
    ) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 16_384];
        let n = stream.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        let dpop_header = req
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("dpop").then(|| v.trim().to_owned())
            })
            .expect("missing DPoP header on token exchange");
        let verified = verify_dpop_proof(&dpop_header).unwrap();
        assert_eq!(verified.htm, "POST");
        assert_eq!(verified.htu, token_url);
        seen_pubkeys
            .lock()
            .unwrap()
            .push(verified.public_key_uncompressed);

        let nonce = expected_nonce.lock().unwrap().clone();
        let id_tok = jwt(&serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "plan-client-id-1",
            "nonce": nonce,
            "exp": now_u64_secs() + 3_600,
        }));
        let body = serde_json::json!({
            "access_token": "plan-at-fresh",
            "refresh_token": "plan-rt-fresh",
            "expires_in": 3600,
            "scope": "openid email https://www.googleapis.com/auth/generative-language.peruserquota",
            "id_token": id_tok,
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDPoP-Nonce: nonce-initial\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
    }

    // 1. Manual login flow
    let (_tmp_m, dir_m) = logins();
    let listener_m = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_m = listener_m.local_addr().unwrap();
    let token_url_m = format!("http://{addr_m}/oauth2/token");
    let nonce_m = Arc::new(Mutex::new(String::new()));
    let pubkeys_m = Arc::new(Mutex::new(Vec::new()));
    let srv_m = tokio::spawn(run_mock_plan_token_server(
        listener_m,
        Arc::clone(&nonce_m),
        Arc::clone(&pubkeys_m),
        token_url_m.clone(),
    ));
    let endpoints_m = GoogleAiPlanEndpoints {
        authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".to_owned(),
        token_url: token_url_m,
    };
    let client_m = GoogleAiPlanClient {
        client_id: "plan-client-id-1".to_owned(),
        client_secret: "plan-client-secret-1".to_owned(),
    };
    let callback_m = Arc::new(Mutex::new(String::new()));
    let cb_slot_m = Arc::clone(&callback_m);
    let nonce_slot_m = Arc::clone(&nonce_m);
    let acct_m = login_google_ai_plan_manual_on(
        &dir_m,
        &endpoints_m,
        client_m,
        move |auth_url| {
            let parsed = reqwest::Url::parse(auth_url).unwrap();
            let mut state = String::new();
            let mut redirect = String::new();
            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "state" => state = v.into_owned(),
                    "redirect_uri" => redirect = v.into_owned(),
                    "nonce" => *nonce_slot_m.lock().unwrap() = v.into_owned(),
                    _ => {}
                }
            }
            *cb_slot_m.lock().unwrap() = format!("{redirect}?code=manual-code-1&state={state}");
        },
        async move { Ok(callback_m.lock().unwrap().clone()) },
    )
    .await
    .unwrap();
    srv_m.await.unwrap();
    assert_eq!(acct_m.client_id, "plan-client-id-1");

    let raw_m: serde_json::Value =
        serde_json::from_slice(&std::fs::read(LoginFile::GoogleAiPlan.path(&dir_m)).unwrap())
            .unwrap();
    let dpop_encoded_m = raw_m["dpop_key"].as_str().unwrap();
    let dpop_bytes_m = URL_SAFE_NO_PAD.decode(dpop_encoded_m).unwrap();
    assert_eq!(
        dpop_bytes_m.len(),
        32,
        "google-ai-plan.json must persist 32-byte raw P-256 scalar for nanocode compatibility, got {} bytes",
        dpop_bytes_m.len()
    );
    let reloaded_m = DpopKey::from_encoded(dpop_encoded_m).unwrap();
    assert_eq!(
        reloaded_m.public_key_uncompressed(),
        &pubkeys_m.lock().unwrap()[0]
    );
    assert!(matches!(
        login_state(&dir_m, LoginFile::GoogleAiPlan),
        LoginState::GoogleAiPlan { .. }
    ));

    // 2. Browser loopback login flow
    let (_tmp_b, dir_b) = logins();
    let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let token_url_b = format!("http://{addr_b}/oauth2/token");
    let nonce_b = Arc::new(Mutex::new(String::new()));
    let pubkeys_b = Arc::new(Mutex::new(Vec::new()));
    let srv_b = tokio::spawn(run_mock_plan_token_server(
        listener_b,
        Arc::clone(&nonce_b),
        Arc::clone(&pubkeys_b),
        token_url_b.clone(),
    ));
    let endpoints_b = GoogleAiPlanEndpoints {
        authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".to_owned(),
        token_url: token_url_b,
    };
    let client_b = GoogleAiPlanClient {
        client_id: "plan-client-id-1".to_owned(),
        client_secret: "plan-client-secret-1".to_owned(),
    };
    let nonce_slot_b = Arc::clone(&nonce_b);
    let acct_b = login_google_ai_plan_browser_on(&dir_b, &endpoints_b, client_b, move |auth_url| {
        let parsed = reqwest::Url::parse(auth_url).unwrap();
        let mut state = String::new();
        let mut redirect = String::new();
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "state" => state = v.into_owned(),
                "redirect_uri" => redirect = v.into_owned(),
                "nonce" => *nonce_slot_b.lock().unwrap() = v.into_owned(),
                _ => {}
            }
        }
        let cb_url = format!("{redirect}?code=browser-code-1&state={state}");
        std::thread::spawn(move || {
            let parsed_cb = reqwest::Url::parse(&cb_url).unwrap();
            let host = parsed_cb.host_str().unwrap();
            let port = parsed_cb.port().unwrap();
            let path_and_query = match parsed_cb.query() {
                Some(q) => format!("{}?{q}", parsed_cb.path()),
                None => parsed_cb.path().to_owned(),
            };
            let mut stream = std::net::TcpStream::connect((host, port)).unwrap();
            let req = format!(
                "GET {path_and_query} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).unwrap();
            let mut resp = Vec::new();
            let _ = stream.read_to_end(&mut resp);
        });
    })
    .await
    .unwrap();
    srv_b.await.unwrap();
    assert_eq!(acct_b.client_id, "plan-client-id-1");

    let raw_b: serde_json::Value =
        serde_json::from_slice(&std::fs::read(LoginFile::GoogleAiPlan.path(&dir_b)).unwrap())
            .unwrap();
    let dpop_encoded_b = raw_b["dpop_key"].as_str().unwrap();
    let dpop_bytes_b = URL_SAFE_NO_PAD.decode(dpop_encoded_b).unwrap();
    assert_eq!(
        dpop_bytes_b.len(),
        32,
        "browser login must persist 32-byte raw P-256 scalar, got {} bytes",
        dpop_bytes_b.len()
    );
    let reloaded_b = DpopKey::from_encoded(dpop_encoded_b).unwrap();
    assert_eq!(
        reloaded_b.public_key_uncompressed(),
        &pubkeys_b.lock().unwrap()[0]
    );
}

#[tokio::test]
async fn google_ai_plan_refresh_retries_invalid_dpop_proof_with_server_date_header() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (_tmp, dir) = logins();
    let path = LoginFile::GoogleAiPlan.path(&dir);
    let scalar = [7_u8; 32];
    let creds = GoogleAiPlanCredentials {
        client: GoogleAiPlanClient {
            client_id: "plan-skew-client".to_owned(),
            client_secret: "plan-skew-secret".to_owned(),
        },
        access_token: "plan-expired-at".to_owned(),
        refresh_token: "plan-skew-rt".to_owned(),
        expires_at: now_u64_secs().saturating_sub(30),
        dpop_key: URL_SAFE_NO_PAD.encode(scalar),
        dpop_nonce: None,
    };
    write_owner_only(&path, &serde_json::to_vec(&creds).unwrap()).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token_url = format!("http://{addr}/oauth2/token");
    let token_url_srv = token_url.clone();
    // Wed, 21 Oct 2015 07:28:00 GMT == Unix 1445412480
    const SERVER_DATE_HEADER: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
    const SERVER_DATE_SECS: u64 = 1_445_412_480;

    let server = tokio::spawn(async move {
        let mut seen_iats = Vec::new();
        for attempt in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0_u8; 16_384];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let dpop_header = req
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("dpop").then(|| v.trim().to_owned())
                })
                .expect("missing DPoP header");
            let verified = verify_dpop_proof(&dpop_header).unwrap();
            assert_eq!(verified.htm, "POST");
            assert_eq!(verified.htu, token_url_srv);
            seen_iats.push(verified.iat);
            if attempt == 0 {
                let body =
                    r#"{"error":"invalid_dpop_proof","error_description":"iat out of window"}"#;
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nDate: {SERVER_DATE_HEADER}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            } else {
                let body = serde_json::json!({
                    "access_token": "plan-skew-refreshed-at",
                    "refresh_token": "plan-skew-rt-2",
                    "expires_in": 3600,
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        }
        seen_iats
    });

    let endpoints = GoogleAiPlanEndpoints {
        authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".to_owned(),
        token_url,
    };
    let in_proc = Arc::new(tokio::sync::Mutex::new(()));
    let snap = resolve_google_ai_plan_token(&path, &endpoints, &in_proc, LOCK_WAIT, None)
        .await
        .unwrap();
    let seen_iats = server.await.unwrap();
    assert_eq!(snap.access_token, "plan-skew-refreshed-at");
    assert_eq!(seen_iats.len(), 2);
    assert_ne!(seen_iats[0], SERVER_DATE_SECS);
    assert_eq!(
        seen_iats[1], SERVER_DATE_SECS,
        "retry DPoP proof must adopt the server Date header timestamp"
    );
}
