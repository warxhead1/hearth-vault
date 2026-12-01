//! `hearth-vault ibkr-oauth ...`: the CLI side of [`hearth_vault::ibkr`].
//! Compiled only with the `ibkr-oauth` feature.

use std::path::{Path, PathBuf};

use clap::Subcommand;
use hearth_vault::ibkr;
use hearth_vault::{SensitiveString, TIER_SIGN_ONLY, TIER_USE_ONLY, VaultStore};
use zeroize::Zeroizing;

use super::{open_vault, refuse_if_non_tty, resolve_prefix, run_redacted, verbose};

#[derive(Subcommand)]
pub(crate) enum IbkrAction {
    /// Generate the IBKR OAuth signature key, encryption key and DH prime.
    ///
    /// The two RSA-2048 private keys go into the vault at tier 4 (never
    /// printed, never injected); the DH prime goes in as hex. Only public
    /// material is written to --out: public_signature.pem,
    /// public_encryption.pem and dhparam.pem, which you upload on IBKR's
    /// OAuth self-service page.
    ///
    /// Generating the 2048-bit safe prime takes about a minute; pass
    /// --dhparam to reuse an existing dhparam.pem instead.
    ///
    /// Example: hearth-vault ibkr-oauth keygen --prefix myapp/ --out ./ibkr-public
    Keygen {
        /// Vault key prefix (e.g. `myapp/`). Defaults to the project marker.
        #[arg(long)]
        prefix: Option<String>,
        /// Directory for the three public files (created if missing).
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Replace existing vault keys and files. IBKR then needs the new
        /// public files and issues a new access token.
        #[arg(long)]
        force: bool,
        /// Reuse the prime from an existing `DH PARAMETERS` PEM (public).
        #[arg(long, value_name = "FILE")]
        dhparam: Option<PathBuf>,
    },
    /// Get a live session token (LST) for the IBKR Web API.
    ///
    /// Runs the OAuth 1.0a Diffie-Hellman handshake inside the vault process
    /// and checks the result against IBKR's signature. The RSA keys, the
    /// access token secret and the DH secret never leave this process. A
    /// token with more than an hour left is cached in the vault (tier 4)
    /// and reused.
    ///
    /// With `-- <cmd>`, the child gets IBKR_OAUTH_LST,
    /// IBKR_OAUTH_LST_EXPIRES_MS, IBKR_OAUTH_CONSUMER_KEY,
    /// IBKR_OAUTH_ACCESS_TOKEN, IBKR_OAUTH_REALM and IBKR_OAUTH_BASE_URL,
    /// and their values are scrubbed from its output. If the child exits 77,
    /// the cached token is dropped so the next run does a fresh handshake;
    /// nothing is retried. Without `--`, the token is printed, and only to a
    /// terminal.
    ///
    /// Example: hearth-vault ibkr-oauth live-session-token --prefix myapp/ -- ./trader
    LiveSessionToken(LstArgs),
}

#[derive(clap::Args)]
pub(crate) struct LstArgs {
    /// Vault key prefix (e.g. `myapp/`). Defaults to the project marker.
    #[arg(long)]
    prefix: Option<String>,
    /// OAuth realm: `limited_poa`, or `test_realm` for IBKR's TESTCONS.
    #[arg(long, default_value = ibkr::DEFAULT_REALM)]
    realm: String,
    /// Web API base URL; the endpoint is `<base>/oauth/live_session_token`.
    #[arg(long, default_value = ibkr::DEFAULT_BASE_URL)]
    base_url: String,
    /// Print JSON (`live_session_token`, `expires_ms`) instead of the bare token.
    #[arg(long)]
    json: bool,
    /// Ignore the cached token and run a new handshake.
    #[arg(long)]
    refresh: bool,
    /// Command to run with the token in its environment (after `--`).
    #[arg(last = true)]
    command: Vec<String>,
}

pub(crate) fn run(
    vault_path: PathBuf,
    backend: Option<&str>,
    action: IbkrAction,
) -> anyhow::Result<()> {
    match action {
        IbkrAction::Keygen {
            prefix,
            out,
            force,
            dhparam,
        } => cmd_keygen(vault_path, backend, prefix, &out, force, dhparam.as_deref()),
        IbkrAction::LiveSessionToken(args) => cmd_live_session_token(vault_path, backend, args),
    }
}

const PUBLIC_FILES: [&str; 3] = [
    "public_signature.pem",
    "public_encryption.pem",
    "dhparam.pem",
];

fn cmd_keygen(
    vault_path: PathBuf,
    backend: Option<&str>,
    prefix: Option<String>,
    out: &Path,
    force: bool,
    dhparam: Option<&Path>,
) -> anyhow::Result<()> {
    let prefix = resolve_prefix(prefix)?;
    let sig_key = format!("{prefix}{}", ibkr::KEY_SIGNATURE);
    let enc_key = format!("{prefix}{}", ibkr::KEY_ENCRYPTION);
    let prime_key = format!("{prefix}{}", ibkr::KEY_DH_PRIME);
    let cache_key = format!("{prefix}{}", ibkr::KEY_LST_CACHE);
    let vault_keys = [&sig_key, &enc_key, &prime_key];

    let mut store = open_vault(vault_path, backend)?;
    let refuse_existing = |store: &VaultStore| -> anyhow::Result<()> {
        let existing: Vec<&str> = vault_keys
            .iter()
            .filter(|k| store.has(k))
            .map(|k| k.as_str())
            .collect();
        if !force && !existing.is_empty() {
            anyhow::bail!(
                "already in the vault: {}. Pass --force to replace them; IBKR then needs \
                 the new public files and issues a new access token.",
                existing.join(", ")
            );
        }
        Ok(())
    };
    refuse_existing(&store)?;
    if !force {
        let present: Vec<&str> = PUBLIC_FILES
            .iter()
            .copied()
            .filter(|f| out.join(f).exists())
            .collect();
        if !present.is_empty() {
            anyhow::bail!(
                "{} already holds {}; pass --force to overwrite",
                out.display(),
                present.join(", ")
            );
        }
    }

    let prime_hex = match dhparam {
        Some(path) => {
            let pem = std::fs::read_to_string(path)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
            ibkr::parse_dhparam_pem(&pem)?
        }
        None => {
            eprintln!("Generating a 2048-bit safe prime for Diffie-Hellman (about a minute)...");
            ibkr::prime_hex(&ibkr::generate_dh_prime())
        }
    };
    let group = ibkr::DhGroup::from_hex(&prime_hex)?;
    let dhparam_pem = ibkr::dhparam_pem(group.prime())?;
    eprintln!("Generating two RSA-2048 keys...");
    let signature = ibkr::generate_rsa_key()?;
    let encryption = ibkr::generate_rsa_key()?;

    // Public files first: they are harmless on their own, and a failure
    // here leaves the vault untouched.
    std::fs::create_dir_all(out)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", out.display()))?;
    for (name, body) in PUBLIC_FILES.iter().zip([
        signature.public_pem.as_str(),
        encryption.public_pem.as_str(),
        dhparam_pem.as_str(),
    ]) {
        let path = out.join(name);
        std::fs::write(&path, body)
            .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))?;
    }

    store.lock_and_refresh()?;
    refuse_existing(&store)?;
    let values = [
        (
            sig_key.as_str(),
            SensitiveString::new(signature.private_pem.as_str()),
            TIER_SIGN_ONLY,
        ),
        (
            enc_key.as_str(),
            SensitiveString::new(encryption.private_pem.as_str()),
            TIER_SIGN_ONLY,
        ),
        (
            prime_key.as_str(),
            SensitiveString::new(prime_hex.as_str()),
            TIER_USE_ONLY,
        ),
    ];
    for (key, value, tier) in &values {
        store.set(key, value, *tier)?;
    }
    // A token minted with the old keys must not outlive them.
    store.delete(&cache_key)?;
    store.save()?;
    let expected: Vec<(&str, &SensitiveString)> = values.iter().map(|(k, v, _)| (*k, v)).collect();
    store.verify_persisted(&expected)?;

    eprintln!(
        "Stored {sig_key} and {enc_key} (tier {TIER_SIGN_ONLY}), {prime_key} (tier {TIER_USE_ONLY})."
    );
    eprintln!("Wrote public files to {}:", out.display());
    for f in PUBLIC_FILES {
        eprintln!("  {f}");
    }
    eprintln!(
        "Next: upload them on IBKR's OAuth self-service page, then store what it issues:\n  \
         hearth-vault set {prefix}{} {prefix}{}\n  \
         hearth-vault set --tier 4 {prefix}{}",
        ibkr::KEY_CONSUMER_KEY,
        ibkr::KEY_ACCESS_TOKEN,
        ibkr::KEY_ACCESS_TOKEN_SECRET,
    );
    Ok(())
}

fn require(store: &VaultStore, key: &str) -> anyhow::Result<SensitiveString> {
    store.get(key)?.ok_or_else(|| {
        anyhow::anyhow!(
            "vault key {key} not found; see `hearth-vault ibkr-oauth keygen --help` and store \
             the values IBKR issued with `hearth-vault set {key}`"
        )
    })
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn cmd_live_session_token(
    vault_path: PathBuf,
    backend: Option<&str>,
    args: LstArgs,
) -> anyhow::Result<()> {
    let LstArgs {
        prefix,
        realm,
        base_url,
        json,
        refresh,
        command,
    } = args;
    let (realm, base_url) = (realm.as_str(), base_url.as_str());
    if command.is_empty() {
        // Printing the token: keep the TTY guard, as github-app-token does.
        refuse_if_non_tty("ibkr-oauth live-session-token")?;
    } else if json {
        anyhow::bail!("--json prints the token; it cannot be combined with `-- <cmd>`");
    }
    let prefix = resolve_prefix(prefix)?;
    let key = |name: &str| format!("{prefix}{name}");
    let cache_key = key(ibkr::KEY_LST_CACHE);

    let mut store = open_vault(vault_path.clone(), backend)?;
    let consumer_key = require(&store, &key(ibkr::KEY_CONSUMER_KEY))?;
    let access_token = require(&store, &key(ibkr::KEY_ACCESS_TOKEN))?;
    let consumer_key = consumer_key.as_str().trim().to_string();
    let access_token = Zeroizing::new(access_token.as_str().trim().to_string());
    let binding = ibkr::cache_binding(&consumer_key, &access_token, realm, base_url);
    let cached = |store: &VaultStore| -> Option<ibkr::LiveSessionToken> {
        let raw = store.get(&cache_key).ok()??;
        ibkr::decode_cache(raw.as_str(), &binding, now_ms())
    };

    let mut lst = if refresh { None } else { cached(&store) };
    if lst.is_none() {
        // Hold the vault lock across the handshake: concurrent runs then
        // mint one token between them instead of invalidating each other's.
        store.lock_and_refresh()?;
        if !refresh {
            lst = cached(&store);
        }
    }
    let lst = match lst {
        Some(hit) => {
            note!("ibkr-oauth: reusing the cached live session token.");
            hit
        }
        None => {
            let secret = require(&store, &key(ibkr::KEY_ACCESS_TOKEN_SECRET))?;
            let sig_pem = require(&store, &key(ibkr::KEY_SIGNATURE))?;
            let enc_pem = require(&store, &key(ibkr::KEY_ENCRYPTION))?;
            let prime = require(&store, &key(ibkr::KEY_DH_PRIME))?;
            let fresh = ibkr::request_live_session_token(
                &ibkr::Credentials {
                    consumer_key: &consumer_key,
                    access_token: &access_token,
                    access_token_secret: secret.as_str().trim(),
                    signature_key_pem: sig_pem.as_str(),
                    encryption_key_pem: enc_pem.as_str(),
                    dh_prime_hex: prime.as_str().trim(),
                },
                base_url,
                realm,
            )?;
            let encoded = ibkr::encode_cache(&fresh, &binding);
            let written = store
                .set(
                    &cache_key,
                    &SensitiveString::new(encoded.as_str()),
                    TIER_SIGN_ONLY,
                )
                .and_then(|()| store.save());
            if let Err(e) = written {
                eprintln!("ibkr-oauth: could not cache the live session token: {e}");
            }
            note!("ibkr-oauth: minted a new live session token.");
            fresh
        }
    };
    // Releases the vault lock before the child runs.
    drop(store);

    if command.is_empty() {
        if json {
            let out = serde_json::json!({
                "live_session_token": lst.token.as_str(),
                "expires_ms": lst.expires_ms,
            });
            println!("{out}");
        } else {
            println!("{}", lst.token.as_str());
        }
        return Ok(());
    }

    let code = run_child(
        &command,
        &lst,
        &consumer_key,
        &access_token,
        realm,
        base_url,
    )?;
    if code == ibkr::LST_REJECTED_EXIT_CODE {
        drop_cached_token(vault_path, backend, &cache_key, &lst);
    }
    std::process::exit(code);
}

/// Run `command` with the token env and its values scrubbed from its output;
/// returns the child's exit code.
fn run_child(
    command: &[String],
    lst: &ibkr::LiveSessionToken,
    consumer_key: &str,
    access_token: &str,
    realm: &str,
    base_url: &str,
) -> anyhow::Result<i32> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("a command is needed after `--`"))?;
    let env = [
        (ibkr::ENV_LST, lst.token.as_str().to_string()),
        (ibkr::ENV_LST_EXPIRES_MS, lst.expires_ms.to_string()),
        (ibkr::ENV_CONSUMER_KEY, consumer_key.to_string()),
        (ibkr::ENV_ACCESS_TOKEN, access_token.to_string()),
        (ibkr::ENV_REALM, realm.to_string()),
        (ibkr::ENV_BASE_URL, base_url.to_string()),
    ];
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    let mut injected = Vec::with_capacity(env.len());
    for (name, value) in env {
        cmd.env(name, &value);
        injected.push((name.to_string(), SensitiveString::new(value)));
    }
    note!(
        "ibkr-oauth: live session token injected into `{program}` (never printed; scrubbed from its output)."
    );
    run_redacted(
        cmd,
        &injected,
        false,
        program,
        std::io::stdout(),
        std::io::stderr(),
    )
}

/// The child reported the token rejected: drop it from the cache, unless
/// another run has already replaced it. Never retries.
fn drop_cached_token(
    vault_path: PathBuf,
    backend: Option<&str>,
    cache_key: &str,
    lst: &ibkr::LiveSessionToken,
) {
    let result = (|| -> anyhow::Result<bool> {
        let mut store = open_vault(vault_path, backend)?;
        store.lock_and_refresh()?;
        let same = store
            .get(cache_key)?
            .is_some_and(|raw| raw.as_str().contains(lst.token.as_str()));
        if same {
            store.delete(cache_key)?;
            store.save()?;
        }
        Ok(same)
    })();
    match result {
        Ok(true) => eprintln!(
            "ibkr-oauth: the command exited {} (token rejected); dropped the cached live \
             session token, so the next run starts a new handshake.",
            ibkr::LST_REJECTED_EXIT_CODE
        ),
        Ok(false) => {}
        Err(e) => eprintln!("ibkr-oauth: could not drop the cached live session token: {e}"),
    }
}
