//! `kata-worker login` / `kata-worker logout`: kata's OWN login for its
//! embedded agent harness.
//!
//! Every file lives in the effective owner's logins directory
//! (`~/.config/kata/logins/`, the home resolved from the account record, never
//! `HOME`). The files and their checks are `kata_login_store`'s;
//! this module is the operator's door to them. It never reads another tool's
//! login.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{IsTerminal as _, Read as _};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use clap::{Subcommand, ValueEnum};
use kata_login_store::{
    self as credential, DeviceCode, Issuer, LoginCheck, LoginFile, LoginProvider, LoginState,
};

const MAX_API_KEY_BYTES: u64 = 4096;

#[derive(Debug, Subcommand)]
pub enum LoginCmd {
    /// Log kata in to OpenAI (ChatGPT subscription OAuth by default, or `--api-key` from stdin).
    #[command(alias = "chatgpt")]
    Openai {
        /// Store an OpenAI API key read from stdin instead of ChatGPT subscription login.
        #[arg(long, conflicts_with_all = ["device_code", "browser", "no_browser"])]
        api_key: bool,
        /// Use the device-code flow (enter a one-time code on any device).
        #[arg(long, conflicts_with_all = ["api_key", "browser", "no_browser"])]
        device_code: bool,
        /// Use the local browser callback flow and open the system browser.
        #[arg(long, conflicts_with_all = ["api_key", "device_code", "no_browser"])]
        browser: bool,
        /// Use the local browser callback flow without automatically opening a browser.
        #[arg(long, conflicts_with_all = ["api_key", "device_code", "browser"])]
        no_browser: bool,
    },
    /// Log kata in to Anthropic (Claude subscription OAuth by default, or `--api-key` from stdin).
    #[command(alias = "claude")]
    Anthropic {
        /// Store an Anthropic API key read from stdin instead of Claude subscription OAuth.
        #[arg(long, conflicts_with_all = ["manual", "browser", "no_browser"])]
        api_key: bool,
        /// Use the manual code-paste flow (works over SSH and headless hosts without port forwarding).
        #[arg(long, conflicts_with_all = ["api_key", "browser", "no_browser"])]
        manual: bool,
        /// Use the local browser callback flow and open the system browser.
        #[arg(long, conflicts_with_all = ["api_key", "manual", "no_browser"])]
        browser: bool,
        /// Use the local browser callback flow without automatically opening a browser.
        #[arg(long, conflicts_with_all = ["api_key", "manual", "browser"])]
        no_browser: bool,
    },
    /// Log kata in to Google (Antigravity subscription OAuth by default, `--ai-plan` for Google AI Plan, or `--api-key` from stdin).
    #[command(alias = "gemini")]
    Google {
        /// Store a Gemini / Vertex Express API key read from stdin instead of Google OAuth.
        #[arg(long, conflicts_with_all = ["ai_plan", "manual", "browser", "no_browser"])]
        api_key: bool,
        /// Log in to a Google AI Plan (Interactions API) instead of an Antigravity subscription.
        #[arg(long, conflicts_with = "api_key")]
        ai_plan: bool,
        /// Use the manual URL/code paste flow (works over SSH and headless hosts without port forwarding).
        #[arg(long, conflicts_with_all = ["api_key", "browser", "no_browser"])]
        manual: bool,
        /// Open the system browser (uses local callback for `--ai-plan`).
        #[arg(long, conflicts_with_all = ["api_key", "manual", "no_browser"])]
        browser: bool,
        /// Print the URL without automatically opening a browser (uses local callback for `--ai-plan`).
        #[arg(long, conflicts_with_all = ["api_key", "manual", "browser"])]
        no_browser: bool,
    },
    /// Report the state of kata's login files (`--check` adds one authenticated no-spend read each).
    Status {
        /// Perform one authenticated, no-spend read per stored login file.
        #[arg(long)]
        check: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LoginProviderArg {
    #[value(alias = "chatgpt")]
    Openai,
    #[value(alias = "claude")]
    Anthropic,
    #[value(alias = "gemini")]
    Google,
}

pub(crate) fn run_login_cmd(cmd: LoginCmd) -> Result<()> {
    let dir = kata_worker::owner_home::kata_logins_dir()?;
    match cmd {
        LoginCmd::Openai { api_key: true, .. } => {
            store_key_from_stdin(&dir, LoginFile::OpenAiApiKey)
        }
        LoginCmd::Openai {
            api_key: false,
            device_code,
            browser,
            no_browser,
        } => {
            let flags = FlowFlags {
                device_code,
                browser,
                no_browser,
            };
            let (flow, why) = chatgpt_flow(flags, |name| std::env::var_os(name));
            println!(
                "kata logs in to ChatGPT with the {}: {why}.",
                flow.as_label()
            );
            match flow {
                ChatGptFlow::DeviceCode => login_chatgpt_device_code(&dir),
                ChatGptFlow::Browser { open_browser } => login_chatgpt_browser(&dir, open_browser),
            }
        }
        LoginCmd::Anthropic { api_key: true, .. } => {
            store_key_from_stdin(&dir, LoginFile::AnthropicApiKey)
        }
        LoginCmd::Anthropic {
            api_key: false,
            manual,
            browser,
            no_browser,
        } => {
            let flags = ClaudeFlowFlags {
                manual,
                browser,
                no_browser,
            };
            let (flow, why) = claude_flow(flags, |name| std::env::var_os(name));
            println!(
                "kata logs in to Claude with the {}: {why}.",
                flow.as_label()
            );
            match flow {
                ClaudeFlow::Manual => login_claude_manual(&dir),
                ClaudeFlow::Browser { open_browser } => login_claude_browser(&dir, open_browser),
            }
        }
        LoginCmd::Google { api_key: true, .. } => {
            store_key_from_stdin(&dir, LoginFile::GoogleApiKey)
        }
        LoginCmd::Google {
            api_key: false,
            ai_plan: false,
            manual,
            browser,
            no_browser,
        } => {
            let open = if manual || no_browser {
                false
            } else if browser {
                true
            } else {
                matches!(
                    claude_flow(ClaudeFlowFlags::default(), |name| std::env::var_os(name)).0,
                    ClaudeFlow::Browser { open_browser: true }
                )
            };
            login_google_antigravity(&dir, open)
        }
        LoginCmd::Google {
            api_key: false,
            ai_plan: true,
            manual,
            browser,
            no_browser,
        } => {
            let flags = ClaudeFlowFlags {
                manual,
                browser,
                no_browser,
            };
            let (flow, why) = claude_flow(flags, |name| std::env::var_os(name));
            println!(
                "kata logs in to Google AI Plan with the {}: {why}.",
                flow.as_label()
            );
            match flow {
                ClaudeFlow::Manual => login_google_ai_plan_manual(&dir),
                ClaudeFlow::Browser { open_browser } => {
                    login_google_ai_plan_browser(&dir, open_browser)
                }
            }
        }
        LoginCmd::Status { check: false } => {
            print!("{}", render_status(&dir));
            Ok(())
        }
        LoginCmd::Status { check: true } => {
            print!("{}", render_status(&dir));
            let (report, verdict) = render_check(&dir, &credential::CheckHosts::default());
            print!("{report}");
            verdict
        }
    }
}

pub(crate) fn run_logout_cmd(provider: LoginProviderArg) -> Result<()> {
    let dir = kata_worker::owner_home::kata_logins_dir()?;
    let provider = match provider {
        LoginProviderArg::Openai => LoginProvider::Openai,
        LoginProviderArg::Anthropic => LoginProvider::Anthropic,
        LoginProviderArg::Google => LoginProvider::Google,
    };
    let removed = credential::logout(&dir, provider)?;
    if removed.is_empty() {
        println!(
            "kata holds no {} login in {}",
            provider.as_label(),
            dir.display()
        );
    }
    for file in removed.files {
        println!("removed {}", file.path(&dir).display());
    }
    for path in removed.crashed_copies {
        println!(
            "removed {} (left by a crashed write or login)",
            path.display()
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChatGptFlow {
    DeviceCode,
    Browser { open_browser: bool },
}

impl ChatGptFlow {
    const fn as_label(self) -> &'static str {
        match self {
            Self::DeviceCode => "device-code flow",
            Self::Browser { open_browser: true } => "browser flow",
            Self::Browser {
                open_browser: false,
            } => "browser flow, without opening a browser",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct FlowFlags {
    device_code: bool,
    browser: bool,
    no_browser: bool,
}

fn chatgpt_flow(
    flags: FlowFlags,
    env: impl Fn(&str) -> Option<OsString>,
) -> (ChatGptFlow, &'static str) {
    if flags.device_code {
        return (ChatGptFlow::DeviceCode, "`--device-code` asked for it");
    }
    if flags.browser {
        return (
            ChatGptFlow::Browser { open_browser: true },
            "`--browser` asked for it",
        );
    }
    if flags.no_browser {
        return (
            ChatGptFlow::Browser {
                open_browser: false,
            },
            "`--no-browser` asked for it",
        );
    }
    let set = |name: &str| env(name).is_some_and(|value| !value.is_empty());
    if set("SSH_CONNECTION") || set("SSH_TTY") {
        return (
            ChatGptFlow::DeviceCode,
            "this session is remote (`SSH_CONNECTION` or `SSH_TTY` is set); `--browser` uses \
             the browser flow",
        );
    }
    if !set("DISPLAY") && !set("WAYLAND_DISPLAY") {
        return (
            ChatGptFlow::DeviceCode,
            "this session has no graphical display (neither `DISPLAY` nor `WAYLAND_DISPLAY` \
             is set); `--browser` uses the browser flow",
        );
    }
    (
        ChatGptFlow::Browser { open_browser: true },
        "this session is local with a display; `--device-code` uses the device-code flow",
    )
}

fn login_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building the login's runtime")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClaudeFlow {
    Manual,
    Browser { open_browser: bool },
}

impl ClaudeFlow {
    const fn as_label(self) -> &'static str {
        match self {
            Self::Manual => "manual code-paste flow",
            Self::Browser { open_browser: true } => "browser flow",
            Self::Browser {
                open_browser: false,
            } => "browser flow, without opening a browser",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ClaudeFlowFlags {
    manual: bool,
    browser: bool,
    no_browser: bool,
}

fn claude_flow(
    flags: ClaudeFlowFlags,
    env: impl Fn(&str) -> Option<OsString>,
) -> (ClaudeFlow, &'static str) {
    if flags.manual {
        return (ClaudeFlow::Manual, "`--manual` asked for it");
    }
    if flags.browser {
        return (
            ClaudeFlow::Browser { open_browser: true },
            "`--browser` asked for it",
        );
    }
    if flags.no_browser {
        return (
            ClaudeFlow::Browser {
                open_browser: false,
            },
            "`--no-browser` asked for it",
        );
    }
    let set = |name: &str| env(name).is_some_and(|value| !value.is_empty());
    if set("SSH_CONNECTION") || set("SSH_TTY") {
        return (
            ClaudeFlow::Manual,
            "this session is remote (`SSH_CONNECTION` or `SSH_TTY` is set); `--browser` uses \
             the local callback flow",
        );
    }
    if !set("DISPLAY") && !set("WAYLAND_DISPLAY") {
        return (
            ClaudeFlow::Manual,
            "this session has no graphical display (neither `DISPLAY` nor `WAYLAND_DISPLAY` \
             is set); `--browser` uses the local callback flow",
        );
    }
    (
        ClaudeFlow::Browser { open_browser: true },
        "this session is local with a display; `--manual` uses the code-paste flow",
    )
}

fn login_claude_manual(dir: &Path) -> Result<()> {
    let account = login_runtime()?.block_on(credential::login_anthropic_claude_manual(
        dir,
        |url| {
            println!(
                "Open this URL in any browser to log kata in to your Claude subscription:\n\n  \
                 {url}\n"
            );
            println!(
                "After approving, copy the `code#state` (or full callback URL) shown on the page, \
                 paste it below, and press Enter:"
            );
        },
        async {
            tokio::task::spawn_blocking(|| {
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| format!("reading pasted code from stdin: {e}"))?;
                let trimmed = line.trim().to_owned();
                if trimmed.is_empty() {
                    return Err("empty input — paste the `code#state` or callback URL".to_owned());
                }
                Ok(trimmed)
            })
            .await
            .map_err(|e| format!("stdin reader task failed: {e}"))?
        },
    ))?;
    print_claude_logged_in(dir, &account);
    Ok(())
}

fn login_claude_browser(dir: &Path, open: bool) -> Result<()> {
    let account = login_runtime()?.block_on(credential::login_anthropic_claude_browser(
        dir,
        |url| {
            println!(
                "Open this URL to log kata in to your Claude subscription (waits five minutes):\n\n  \
                 {url}\n"
            );
            println!(
                "On a remote/SSH host, use `kata-worker login anthropic --manual` instead \
                 (no port forwarding required)."
            );
            if open {
                open_browser(url);
            }
        },
    ))?;
    print_claude_logged_in(dir, &account);
    Ok(())
}

fn print_claude_logged_in(dir: &Path, account: &credential::ClaudeAccount) {
    println!(
        "kata is logged in to Claude (account {}, org {}); its login is {}",
        account.account_id,
        account.organization_id,
        LoginFile::AnthropicClaude.path(dir).display()
    );
}

fn login_google_antigravity(dir: &Path, open: bool) -> Result<()> {
    let account = login_runtime()?.block_on(credential::login_google_antigravity(
        dir,
        |url| {
            println!(
                "Open this URL in any browser to log kata in to Google Antigravity:\n\n  {url}\n"
            );
            println!(
                "After approving, copy the authorization code or full callback URL \
                 (`https://antigravity.google/oauth-callback?...`), paste it below, and press Enter:"
            );
            if open {
                open_browser(url);
            }
        },
        read_pasted_callback("paste the Antigravity authorization code or callback URL"),
    ))?;
    let project = if account.project.is_empty() {
        "default".to_owned()
    } else {
        account.project
    };
    println!(
        "kata is logged in to Google Antigravity (project {project}); its login is {}",
        LoginFile::GoogleAntigravity.path(dir).display()
    );
    Ok(())
}

fn login_google_ai_plan_manual(dir: &Path) -> Result<()> {
    let account = login_runtime()?.block_on(credential::login_google_ai_plan_manual(
        dir,
        |url| {
            println!(
                "Open this URL in any browser to log kata in to your Google AI Plan:\n\n  {url}\n"
            );
            println!(
                "After approving, your browser will redirect to a localhost callback URL. \
                 Copy that full URL from the address bar, paste it below, and press Enter:"
            );
        },
        read_pasted_callback("paste the full Google AI Plan callback URL"),
    ))?;
    println!(
        "kata is logged in to Google AI Plan (client {}); its login is {}",
        account.client_id,
        LoginFile::GoogleAiPlan.path(dir).display()
    );
    Ok(())
}

fn login_google_ai_plan_browser(dir: &Path, open: bool) -> Result<()> {
    let account =
        login_runtime()?.block_on(credential::login_google_ai_plan_browser(dir, |url| {
            println!(
                "Open this URL to log kata in to your Google AI Plan (waits five minutes):\n\n  \
                 {url}\n"
            );
            println!(
                "On a remote/SSH host, use `kata-worker login google --ai-plan --manual` instead \
                 (no port forwarding required)."
            );
            if open {
                open_browser(url);
            }
        }))?;
    println!(
        "kata is logged in to Google AI Plan (client {}); its login is {}",
        account.client_id,
        LoginFile::GoogleAiPlan.path(dir).display()
    );
    Ok(())
}

async fn read_pasted_callback(empty_hint: &'static str) -> std::result::Result<String, String> {
    tokio::task::spawn_blocking(move || {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("reading pasted callback from stdin: {e}"))?;
        let trimmed = line.trim().to_owned();
        if trimmed.is_empty() {
            return Err(format!("empty input — {empty_hint}"));
        }
        Ok(trimmed)
    })
    .await
    .map_err(|e| format!("stdin reader task failed: {e}"))?
}

fn login_chatgpt_browser(dir: &Path, open: bool) -> Result<()> {
    let account = login_runtime()?.block_on(credential::login_openai_chatgpt(dir, |url| {
        println!("Open this URL to log kata in to ChatGPT (it waits five minutes):\n\n  {url}\n");
        println!(
            "The callback is localhost:1455 (or 1457). On a remote host, forward it first \
             (ssh -L 1455:localhost:1455 <host>), or use `kata-worker login openai --device-code`, \
             which needs no forward."
        );
        if open {
            open_browser(url);
        }
    }))?;
    print_logged_in(dir, &account);
    Ok(())
}

fn login_chatgpt_device_code(dir: &Path) -> Result<()> {
    let account = login_runtime()?.block_on(credential::login_openai_device_code(
        dir,
        &Issuer::default(),
        |code| print!("{}", device_code_prompt(code)),
        interrupted(),
    ))?;
    print_logged_in(dir, &account);
    Ok(())
}

async fn interrupted() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

fn device_code_prompt(code: &DeviceCode) -> String {
    let expires = chrono::DateTime::from_timestamp_millis(code.expires_at_ms)
        .map_or_else(|| "at no stated time".to_owned(), |at| at.to_rfc3339());
    format!(
        "To log kata in to ChatGPT, open this page on any device and sign in:\n\n  {}\n\n\
         then enter this one-time code (it expires {expires}):\n\n  {}\n\n\
         Continue only if you started this login with `kata-worker login openai`; if a website or \
         another person gave you this code, cancel. Waiting for the approval (Ctrl-C stores \
         nothing).\n",
        code.verification_url, code.user_code
    )
}

fn print_logged_in(dir: &Path, account: &credential::ChatGptAccount) {
    println!(
        "kata is logged in to ChatGPT (account {}); its login is {}",
        account.account_id,
        LoginFile::OpenAiChatGpt.path(dir).display()
    );
}

fn open_browser(url: &str) {
    let _ = std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn store_key_from_stdin(dir: &Path, file: LoginFile) -> Result<()> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        bail!(
            "`{}` reads the key from stdin, and stdin is a terminal that would echo it; pipe \
             it instead, e.g. `{} < key-file`",
            file.login_command(),
            file.login_command()
        );
    }
    let mut text = String::new();
    stdin
        .lock()
        .take(MAX_API_KEY_BYTES + 1)
        .read_to_string(&mut text)
        .context("reading the API key from stdin")?;
    if text.len() as u64 > MAX_API_KEY_BYTES {
        bail!("the API key on stdin is longer than {MAX_API_KEY_BYTES} bytes");
    }
    let key = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    credential::store_api_key(dir, file, key)?;
    println!("stored {}", file.path(dir).display());
    Ok(())
}

fn render_status(dir: &Path) -> String {
    let mut out = format!("kata logins in {}\n", dir.display());
    for file in LoginFile::ALL {
        let state = match credential::login_state(dir, file) {
            LoginState::Absent => format!("absent (`{}` writes it)", file.login_command()),
            LoginState::Insecure(reason) => format!("REFUSED, not owner-only: {reason}"),
            LoginState::Malformed(reason) => format!("REFUSED, unreadable: {reason}"),
            LoginState::ApiKey => "an API key is stored".to_owned(),
            LoginState::ChatGpt {
                account_id: None, ..
            } => "no completed ChatGPT login (run `kata-worker login openai`)".to_owned(),
            LoginState::ChatGpt {
                account_id: Some(account),
                access_expires_at_ms,
                refresh_token,
                revision,
            } => format!(
                "ChatGPT login for account {account}; access token expires {}; refresh token \
                 {}; revision {revision}",
                access_expires_at_ms
                    .and_then(chrono::DateTime::from_timestamp_millis)
                    .map_or_else(|| "at no stated time".to_owned(), |at| at.to_rfc3339()),
                if refresh_token { "stored" } else { "ABSENT" },
            ),
            LoginState::Claude {
                account_id: None, ..
            } => "no completed Claude subscription login (run `kata-worker login anthropic`)"
                .to_owned(),
            LoginState::Claude {
                account_id: Some(account),
                organization_id,
                access_expires_at_ms,
                refresh_token,
                revision,
            } => format!(
                "Claude subscription login for account {account} (org {}); access token expires \
                 {}; refresh token {}; revision {revision}",
                organization_id.as_deref().unwrap_or("unknown"),
                access_expires_at_ms
                    .and_then(chrono::DateTime::from_timestamp_millis)
                    .map_or_else(|| "at no stated time".to_owned(), |at| at.to_rfc3339()),
                if refresh_token { "stored" } else { "ABSENT" },
            ),
            LoginState::GoogleAntigravity {
                project,
                access_expires_at_s,
                refresh_token,
            } => format!(
                "Google Antigravity subscription login (project {}); access token expires {}; \
                 refresh token {}",
                if project.is_empty() {
                    "default"
                } else {
                    project.as_str()
                },
                i64::try_from(access_expires_at_s)
                    .ok()
                    .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
                    .map_or_else(|| "at no stated time".to_owned(), |at| at.to_rfc3339()),
                if refresh_token { "stored" } else { "ABSENT" },
            ),
            LoginState::GoogleAiPlan {
                client_id,
                access_expires_at_s,
                refresh_token,
            } => format!(
                "Google AI Plan login (client {client_id}); access token expires {}; refresh \
                 token {}",
                i64::try_from(access_expires_at_s)
                    .ok()
                    .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
                    .map_or_else(|| "at no stated time".to_owned(), |at| at.to_rfc3339()),
                if refresh_token { "stored" } else { "ABSENT" },
            ),
        };
        let _ = writeln!(out, "  {}: {state}", file.file_name());
    }
    out
}

fn render_check(dir: &Path, hosts: &credential::CheckHosts) -> (String, Result<()>) {
    let mut out = "checked (one authenticated read each, no spend):\n".to_owned();
    let mut failed = Vec::new();
    for file in LoginFile::ALL {
        let check = credential::check_login(dir, file, hosts);
        let detail = match &check {
            LoginCheck::Absent => "nothing stored, not checked".to_owned(),
            LoginCheck::Ok(detail)
            | LoginCheck::Refused(detail)
            | LoginCheck::Expired(detail)
            | LoginCheck::Unchecked(detail) => detail.clone(),
        };
        if !matches!(check, LoginCheck::Absent | LoginCheck::Ok(_)) {
            failed.push(file.file_name());
        }
        let _ = writeln!(out, "  {}: {}: {detail}", file.file_name(), check.label());
    }
    if failed.is_empty() {
        return (out, Ok(()));
    }
    let refusal = anyhow::anyhow!(
        "{} stored login(s) did not check `ok`: {}",
        failed.len(),
        failed.join(", ")
    );
    (out, Err(refusal))
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::{Cli, Command};

    const DEVICE: ChatGptFlow = ChatGptFlow::DeviceCode;
    const BROWSER: ChatGptFlow = ChatGptFlow::Browser { open_browser: true };
    const PRINT_ONLY: ChatGptFlow = ChatGptFlow::Browser {
        open_browser: false,
    };

    fn flow(flags: FlowFlags, vars: &[(&str, &str)]) -> ChatGptFlow {
        chatgpt_flow(flags, |name| {
            vars.iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| OsString::from(value))
        })
        .0
    }

    #[test]
    fn the_session_picks_the_chatgpt_flow_and_each_flag_overrides_it() {
        let ssh = ("SSH_CONNECTION", "192.0.2.1 50000 192.0.2.2 22");
        let tty = ("SSH_TTY", "/dev/pts/3");
        let x11 = ("DISPLAY", ":0");
        let wayland = ("WAYLAND_DISPLAY", "wayland-0");
        let sessions: [(&[(&str, &str)], ChatGptFlow); 10] = [
            (&[], DEVICE),
            (&[x11], BROWSER),
            (&[wayland], BROWSER),
            (&[x11, wayland], BROWSER),
            (&[ssh], DEVICE),
            (&[tty], DEVICE),
            (&[x11, ssh], DEVICE),
            (&[wayland, tty], DEVICE),
            (&[("DISPLAY", ""), ("WAYLAND_DISPLAY", "")], DEVICE),
            (&[x11, ("SSH_CONNECTION", ""), ("SSH_TTY", "")], BROWSER),
        ];
        for (vars, expected) in sessions {
            assert_eq!(flow(FlowFlags::default(), vars), expected, "{vars:?}");
            for (flags, forced) in [
                (
                    FlowFlags {
                        device_code: true,
                        ..FlowFlags::default()
                    },
                    DEVICE,
                ),
                (
                    FlowFlags {
                        browser: true,
                        ..FlowFlags::default()
                    },
                    BROWSER,
                ),
                (
                    FlowFlags {
                        no_browser: true,
                        ..FlowFlags::default()
                    },
                    PRINT_ONLY,
                ),
            ] {
                assert_eq!(flow(flags, vars), forced, "{flags:?} {vars:?}");
            }
        }
    }

    #[test]
    fn contradictory_login_flags_refuse_naming_both() {
        let flags = ["--api-key", "--device-code", "--browser", "--no-browser"];
        for (index, first) in flags.iter().enumerate() {
            for second in &flags[index + 1..] {
                let error = Cli::try_parse_from(["kata-worker", "login", "openai", first, second])
                    .err()
                    .unwrap_or_else(|| panic!("{first} {second} parsed"))
                    .to_string();
                assert!(
                    error.contains(first) && error.contains(second),
                    "{first} {second}: {error}"
                );
            }
        }
        for (flag, expected) in [
            ("--device-code", (true, false, false)),
            ("--browser", (false, true, false)),
            ("--no-browser", (false, false, true)),
        ] {
            let cli = Cli::try_parse_from(["kata-worker", "login", "openai", flag]).unwrap();
            let Command::Login {
                cmd:
                    LoginCmd::Openai {
                        api_key: false,
                        device_code,
                        browser,
                        no_browser,
                    },
            } = cli.command
            else {
                panic!("{flag} parsed to another command");
            };
            assert_eq!((device_code, browser, no_browser), expected, "{flag}");
        }

        let anthropic_flags = ["--api-key", "--manual", "--browser", "--no-browser"];
        for (index, first) in anthropic_flags.iter().enumerate() {
            for second in &anthropic_flags[index + 1..] {
                let error =
                    Cli::try_parse_from(["kata-worker", "login", "anthropic", first, second])
                        .err()
                        .unwrap_or_else(|| panic!("anthropic {first} {second} parsed"))
                        .to_string();
                assert!(
                    error.contains(first) && error.contains(second),
                    "anthropic {first} {second}: {error}"
                );
            }
        }
        let cflow = |flags: ClaudeFlowFlags, vars: &[(&str, &str)]| -> ClaudeFlow {
            claude_flow(flags, |name| {
                vars.iter()
                    .find(|(var, _)| *var == name)
                    .map(|(_, value)| OsString::from(value))
            })
            .0
        };
        assert_eq!(
            cflow(ClaudeFlowFlags::default(), &[("SSH_CONNECTION", "1 2 3 4")]),
            ClaudeFlow::Manual
        );
        assert_eq!(
            cflow(ClaudeFlowFlags::default(), &[("DISPLAY", ":0")]),
            ClaudeFlow::Browser { open_browser: true }
        );
        assert_eq!(
            cflow(
                ClaudeFlowFlags {
                    manual: true,
                    ..ClaudeFlowFlags::default()
                },
                &[("DISPLAY", ":0")],
            ),
            ClaudeFlow::Manual
        );
        assert_eq!(
            cflow(
                ClaudeFlowFlags {
                    no_browser: true,
                    ..ClaudeFlowFlags::default()
                },
                &[("SSH_CONNECTION", "1 2 3 4")],
            ),
            ClaudeFlow::Browser {
                open_browser: false
            }
        );

        for (first, second) in [
            ("--api-key", "--ai-plan"),
            ("--api-key", "--manual"),
            ("--api-key", "--browser"),
            ("--api-key", "--no-browser"),
            ("--manual", "--browser"),
            ("--manual", "--no-browser"),
            ("--browser", "--no-browser"),
        ] {
            let error = Cli::try_parse_from(["kata-worker", "login", "google", first, second])
                .err()
                .unwrap_or_else(|| panic!("google {first} {second} parsed"))
                .to_string();
            assert!(
                error.contains(first) && error.contains(second),
                "google {first} {second}: {error}"
            );
        }
        let cli = Cli::try_parse_from(["kata-worker", "login", "google", "--ai-plan", "--manual"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Command::Login {
                cmd: LoginCmd::Google {
                    api_key: false,
                    ai_plan: true,
                    manual: true,
                    browser: false,
                    no_browser: false,
                }
            }
        ));
    }

    #[test]
    fn the_device_code_prompt_names_the_page_the_code_and_its_expiry() {
        let prompt = device_code_prompt(&DeviceCode {
            verification_url: "https://issuer.invalid/codex/device".to_owned(),
            user_code: "ABCD-1234".to_owned(),
            expires_at_ms: 1_800_000_000_000,
        });
        assert!(
            prompt.contains("\n  https://issuer.invalid/codex/device\n"),
            "{prompt}"
        );
        assert!(prompt.contains("\n  ABCD-1234\n"), "{prompt}");
        assert!(
            prompt.contains("expires 2027-01-15T08:00:00+00:00"),
            "{prompt}"
        );
    }

    #[test]
    fn login_status_reports_each_file_offline() {
        use std::os::unix::fs::PermissionsExt as _;

        let home = tempfile::tempdir().unwrap();
        let dir = credential::logins_dir(home.path());
        let absent = render_status(&dir);
        assert!(
            absent.contains("openai-chatgpt.json: absent (`kata-worker login openai` writes it)"),
            "{absent}"
        );
        assert!(
            absent.contains(
                "anthropic-claude.json: absent (`kata-worker login anthropic` writes it)"
            ),
            "{absent}"
        );
        assert!(
            absent.contains("anthropic-api-key: absent (`kata-worker login anthropic --api-key`"),
            "{absent}"
        );
        assert!(
            absent
                .contains("google-antigravity.json: absent (`kata-worker login google` writes it)"),
            "{absent}"
        );
        assert!(
            absent.contains(
                "google-ai-plan.json: absent (`kata-worker login google --ai-plan` writes it)"
            ),
            "{absent}"
        );
        assert!(
            absent.contains("google-api-key: absent (`kata-worker login google --api-key`"),
            "{absent}"
        );

        credential::store_api_key(&dir, LoginFile::OpenAiApiKey, "sk-status").unwrap();
        let stored = render_status(&dir);
        assert!(
            stored.contains("openai-api-key: an API key is stored"),
            "{stored}"
        );
        assert!(!stored.contains("sk-status"), "{stored}");

        let path = LoginFile::OpenAiApiKey.path(&dir);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let refused = render_status(&dir);
        assert!(
            refused.contains("openai-api-key: REFUSED, not owner-only"),
            "{refused}"
        );
        assert!(refused.contains(&path.display().to_string()), "{refused}");
    }

    #[test]
    fn login_status_check_names_each_verdict_and_fails_on_any_not_ok() {
        let cli = Cli::try_parse_from(["kata-worker", "login", "status", "--check"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Login {
                cmd: LoginCmd::Status { check: true }
            }
        ));
        let cli = Cli::try_parse_from(["kata-worker", "login", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Login {
                cmd: LoginCmd::Status { check: false }
            }
        ));

        let held = tokio::net::TcpSocket::new_v4().unwrap();
        held.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let dead = held.local_addr().unwrap();
        assert_eq!(
            std::net::TcpListener::bind(dead)
                .map(drop)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::AddrInUse),
            "another socket could bind the dead port {dead}"
        );
        let hosts = credential::CheckHosts::local_for_test(&format!("http://{dead}"));
        let home = tempfile::tempdir().unwrap();
        let dir = credential::logins_dir(home.path());
        let (report, verdict) = render_check(&dir, &hosts);
        assert!(verdict.is_ok(), "{report}");
        for file in LoginFile::ALL {
            assert!(
                report.contains(&format!("  {}: absent: ", file.file_name())),
                "{report}"
            );
        }

        credential::store_api_key(&dir, LoginFile::OpenAiApiKey, "sk-check-a").unwrap();
        credential::store_api_key(&dir, LoginFile::AnthropicApiKey, "sk-check-b").unwrap();
        let (report, verdict) = render_check(&dir, &hosts);
        let refusal = verdict.expect_err("a stored login that is not `ok` fails the command");
        assert_eq!(
            refusal.to_string(),
            "2 stored login(s) did not check `ok`: openai-api-key, anthropic-api-key",
            "{report}"
        );
        assert!(report.contains("  openai-api-key: unchecked: "), "{report}");
        assert!(
            report.contains("  anthropic-api-key: unchecked: "),
            "{report}"
        );
        assert!(
            report.contains("  openai-chatgpt.json: absent: "),
            "{report}"
        );
        assert!(!report.contains("sk-check"), "{report}");
        drop(held);
    }
}
