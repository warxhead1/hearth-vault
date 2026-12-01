//! End-to-end tests for `hearth-vault ibkr-oauth`: keygen into a throwaway
//! vault, then the live session token handshake against a local mock of
//! IBKR's `/oauth/live_session_token` endpoint, which checks the request's
//! RSA-SHA256 signature and runs the server side of the Diffie-Hellman
//! exchange. Nothing here talks to IBKR.
#![cfg(all(feature = "ibkr-oauth", unix))]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hearth_vault::ibkr;
use predicates::prelude::*;
use rsa::pkcs1v15::Pkcs1v15Encrypt;
use rsa::pkcs8::DecodePublicKey;
use rsa::sha2::Sha256;
use tempfile::TempDir;

const TEST_PASSPHRASE: &str = "ibkr-test-fixture-passphrase-not-a-real-secret";
const CONSUMER_KEY: &str = "TESTCONSX"; // hearth-vault:allow gitleaks:allow (synthetic)
const ACCESS_TOKEN: &str = "fixture-access-token-0123"; // hearth-vault:allow gitleaks:allow (synthetic)

/// RFC 3526 group 14 (2048-bit MODP), a public safe prime.
const DH_PRIME: &str = concat!(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd", // hearth-vault:allow gitleaks:allow (public RFC 3526 prime)
    "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed", // hearth-vault:allow gitleaks:allow (public RFC 3526 prime)
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f", // hearth-vault:allow gitleaks:allow (public RFC 3526 prime)
    "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b", // hearth-vault:allow gitleaks:allow (public RFC 3526 prime)
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa0510", // hearth-vault:allow gitleaks:allow (public RFC 3526 prime)
    "15728e5a8aacaa68ffffffffffffffff", // hearth-vault:allow gitleaks:allow (public RFC 3526 prime)
);

/// Child half of the exec tests (see tests/cli.rs for the self-re-invoking
/// pattern). Prints the LST in clear, which redaction must scrub, and the
/// LST's signature over the consumer key, which proves the child got the
/// right token without revealing it.
#[test]
fn helper_ibkr_child() {
    if std::env::var("HV_TEST_IBKR_CHILD").is_err() {
        return;
    }
    let lst = std::env::var("IBKR_OAUTH_LST").unwrap_or_default();
    let consumer = std::env::var("IBKR_OAUTH_CONSUMER_KEY").unwrap_or_default();
    println!("IBKR_CHILD_LST:{lst}:END");
    for name in [
        "IBKR_OAUTH_LST_EXPIRES_MS",
        "IBKR_OAUTH_CONSUMER_KEY",
        "IBKR_OAUTH_ACCESS_TOKEN",
        "IBKR_OAUTH_REALM",
        "IBKR_OAUTH_BASE_URL",
    ] {
        let value = std::env::var(name).unwrap_or_default();
        eprintln!("IBKR_CHILD_ENV:{name}={value}:END");
        println!("IBKR_CHILD_SET:{name}:{}", !value.is_empty());
    }
    if let Ok(key) = STANDARD.decode(lst.as_bytes()) {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
        let tag = ring::hmac::sign(&key, consumer.as_bytes());
        println!("IBKR_CHILD_SIG:{}:END", ibkr::hex_encode(tag.as_ref()));
    }
    if let Ok(code) = std::env::var("HV_TEST_IBKR_EXIT") {
        std::process::exit(code.parse().unwrap());
    }
}

struct Fixture {
    home: TempDir,
    out: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let home = TempDir::new().unwrap();
        let out = home.path().join("public");
        Self { home, out }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::cargo_bin("hearth-vault").unwrap();
        cmd.env_clear()
            .env("HEARTH_VAULT_HOME", self.home.path())
            .env("HEARTH_VAULT_PASSPHRASE", TEST_PASSPHRASE);
        for key in ["PATH", "HOME", "TMPDIR"] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
        cmd
    }

    fn dhparam_file(&self) -> PathBuf {
        let group = ibkr::DhGroup::from_hex(DH_PRIME).unwrap();
        let path = self.home.path().join("existing-dhparam.pem");
        std::fs::write(&path, ibkr::dhparam_pem(group.prime()).unwrap()).unwrap();
        path
    }

    fn keygen(&self) {
        let dh = self.dhparam_file();
        self.cmd()
            .args(["ibkr-oauth", "keygen", "--prefix", "myapp/", "--out"])
            .arg(&self.out)
            .arg("--dhparam")
            .arg(&dh)
            .assert()
            .success()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains("PRIVATE KEY").not());
    }

    fn set(&self, key: &str, value: &str, tier: Option<&str>) {
        let mut cmd = self.cmd();
        cmd.arg("set");
        if let Some(t) = tier {
            cmd.args(["--tier", t]);
        }
        cmd.arg(key)
            .write_stdin(format!("{value}\n"))
            .assert()
            .success();
    }

    /// Store what IBKR's portal would issue: a secret encrypted to the
    /// public encryption key from keygen. Returns the plaintext as hex.
    fn store_portal_values(&self) -> String {
        let pem = std::fs::read_to_string(self.out.join("public_encryption.pem")).unwrap();
        let public = rsa::PublicKey::from_public_key_pem(&pem).unwrap();
        let mut plain = [0u8; 32];
        getrandom::fill(&mut plain).unwrap();
        let ct = public
            .encrypt(&mut getrandom::SysRng, Pkcs1v15Encrypt, &plain)
            .unwrap();
        self.set("myapp/ibkr_oauth_consumer_key", CONSUMER_KEY, None);
        self.set("myapp/ibkr_oauth_access_token", ACCESS_TOKEN, None);
        self.set(
            "myapp/ibkr_oauth_access_token_secret",
            &STANDARD.encode(ct),
            Some("4"),
        );
        ibkr::hex_encode(&plain)
    }

    fn lst_cmd(&self, server: &MockIbkr, extra: &[&str]) -> Command {
        let mut cmd = self.cmd();
        cmd.args(["ibkr-oauth", "live-session-token", "--prefix", "myapp/"])
            .args(["--base-url", &server.base_url])
            .args(extra);
        cmd
    }

    fn lst_exec(&self, server: &MockIbkr, extra: &[&str], child_env: &[(&str, &str)]) -> Command {
        let mut cmd = self.lst_cmd(server, extra);
        cmd.arg("--")
            .arg(std::env::current_exe().unwrap())
            .args(["helper_ibkr_child", "--exact", "--nocapture"])
            .env("HV_TEST_IBKR_CHILD", "1");
        for (k, v) in child_env {
            cmd.env(k, v);
        }
        cmd
    }
}

#[derive(Default)]
struct ServerState {
    requests: AtomicUsize,
    bad_signature: AtomicBool,
    /// (LST, signature) of the last token issued.
    last: Mutex<Option<(String, String)>>,
    failures: Mutex<Vec<String>>,
}

struct MockIbkr {
    base_url: String,
    state: Arc<ServerState>,
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.extend(ibkr::hex_decode(&s[i + 1..i + 3]).unwrap());
            i += 3;
        } else {
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
    }
    out
}

fn parse_oauth_header(h: &str) -> BTreeMap<String, String> {
    let rest = h.strip_prefix("OAuth ").expect("OAuth scheme");
    rest.split(", ")
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap();
            (k.to_string(), v.trim_matches('"').to_string())
        })
        .collect()
}

impl MockIbkr {
    /// `prepend_hex` and the signature public key are what the real server
    /// holds: the access token secret's plaintext and the uploaded PEM.
    fn start(prepend_hex: String, public_signature_pem: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{port}/v1/api");
        let state = Arc::new(ServerState::default());
        let (st, url) = (state.clone(), base_url.clone());
        let public = rsa::PublicKey::from_public_key_pem(&public_signature_pem).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let result = handle(&mut stream, &st, &url, &prepend_hex, &public);
                if let Err(e) = result {
                    st.failures.lock().unwrap().push(e.clone());
                    let _ = write!(
                        stream,
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{e}",
                        e.len()
                    );
                }
            }
        });
        Self { base_url, state }
    }

    fn requests(&self) -> usize {
        self.state.requests.load(Ordering::SeqCst)
    }

    fn last(&self) -> (String, String) {
        self.state.last.lock().unwrap().clone().unwrap()
    }

    fn assert_no_failures(&self) {
        let f = self.state.failures.lock().unwrap();
        assert!(f.is_empty(), "mock server rejected requests: {f:?}");
    }
}

fn handle(
    stream: &mut std::net::TcpStream,
    st: &ServerState,
    base_url: &str,
    prepend_hex: &str,
    public: &rsa::PublicKey,
) -> Result<(), String> {
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|e| e.to_string())?;
    let mut auth = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(": ")
            && k.eq_ignore_ascii_case("authorization")
        {
            auth = Some(v.to_string());
        }
    }
    st.requests.fetch_add(1, Ordering::SeqCst);
    if request_line != "POST /v1/api/oauth/live_session_token HTTP/1.1\r\n" {
        return Err(format!("unexpected request line {request_line:?}"));
    }
    let mut params = parse_oauth_header(&auth.ok_or("no Authorization header")?);
    if params.remove("realm").as_deref() != Some("limited_poa") {
        return Err("wrong realm".into());
    }
    let signature = params.remove("oauth_signature").ok_or("no signature")?;
    for (k, want) in [
        ("oauth_consumer_key", CONSUMER_KEY),
        ("oauth_token", ACCESS_TOKEN),
        ("oauth_signature_method", "RSA-SHA256"),
    ] {
        if params.get(k).map(String::as_str) != Some(want) {
            return Err(format!("wrong {k}"));
        }
    }
    let url = format!("{base_url}/oauth/live_session_token");
    let base = ibkr::base_string("POST", &url, &params, prepend_hex);
    let sig = STANDARD
        .decode(percent_decode(&signature))
        .map_err(|_| "signature is not base64")?;
    public
        .pkcs1v15_verify::<Sha256>(base.as_bytes(), &sig)
        .map_err(|_| "bad RSA-SHA256 signature")?;

    let group = ibkr::DhGroup::from_hex(DH_PRIME).unwrap();
    let b = ibkr::random_exponent().unwrap();
    let challenge = params
        .get("diffie_hellman_challenge")
        .ok_or("no challenge")?;
    let k = group
        .shared_secret(&b, challenge)
        .map_err(|e| e.to_string())?;
    let lst = ibkr::compute_lst(&k, prepend_hex).unwrap();
    let key = STANDARD.decode(lst.as_bytes()).unwrap();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    let mut lst_sig = ibkr::hex_encode(ring::hmac::sign(&key, CONSUMER_KEY.as_bytes()).as_ref());
    if st.bad_signature.load(Ordering::SeqCst) {
        lst_sig = "00".repeat(20);
    }
    *st.last.lock().unwrap() = Some((lst.to_string(), lst_sig.clone()));
    let expires = chrono::Utc::now().timestamp_millis() + 24 * 3600 * 1000;
    let body = serde_json::json!({
        "diffie_hellman_response": group.challenge(&b),
        "live_session_token_signature": lst_sig,
        "live_session_token_expiration": expires,
    })
    .to_string();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(|e| e.to_string())
}

fn setup() -> (Fixture, MockIbkr) {
    let fx = Fixture::new();
    fx.keygen();
    let prepend = fx.store_portal_values();
    let sig_pem = std::fs::read_to_string(fx.out.join("public_signature.pem")).unwrap();
    let server = MockIbkr::start(prepend, sig_pem);
    (fx, server)
}

fn stdout_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn read_dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn keygen_writes_only_public_files_and_refuses_to_overwrite() {
    let fx = Fixture::new();
    fx.keygen();
    assert_eq!(
        read_dir_names(&fx.out),
        [
            "dhparam.pem",
            "public_encryption.pem",
            "public_signature.pem"
        ]
    );
    for name in read_dir_names(&fx.out) {
        let body = std::fs::read_to_string(fx.out.join(&name)).unwrap();
        assert!(!body.contains("PRIVATE"), "{name} holds private material");
    }
    let dh = std::fs::read_to_string(fx.out.join("dhparam.pem")).unwrap();
    assert_eq!(ibkr::parse_dhparam_pem(&dh).unwrap(), DH_PRIME);

    let list = fx.cmd().arg("list").output().unwrap();
    let list = stdout_of(&list);
    for key in [
        "myapp/ibkr_oauth_signature_key",
        "myapp/ibkr_oauth_encryption_key",
        "myapp/ibkr_oauth_dh_prime",
    ] {
        assert!(list.contains(key), "{key} missing from list:\n{list}");
    }

    let dh_file = fx.dhparam_file();
    fx.cmd()
        .args(["ibkr-oauth", "keygen", "--prefix", "myapp/", "--out"])
        .arg(&fx.out)
        .arg("--dhparam")
        .arg(&dh_file)
        .assert()
        .failure()
        .stderr(predicate::str::contains("already in the vault"));

    let before = std::fs::read(fx.out.join("public_signature.pem")).unwrap();
    fx.cmd()
        .args([
            "ibkr-oauth",
            "keygen",
            "--prefix",
            "myapp/",
            "--force",
            "--out",
        ])
        .arg(&fx.out)
        .arg("--dhparam")
        .arg(&dh_file)
        .assert()
        .success();
    let after = std::fs::read(fx.out.join("public_signature.pem")).unwrap();
    assert_ne!(before, after, "--force must replace the keys");
}

#[test]
fn private_keys_are_tier_four_and_not_exec_injected() {
    let fx = Fixture::new();
    fx.keygen();
    let out = fx
        .cmd()
        .args(["exec", "--prefix", "myapp/", "--", "env"])
        .output()
        .unwrap();
    let env = stdout_of(&out);
    assert!(!env.contains("IBKR_OAUTH_SIGNATURE_KEY"));
    assert!(!env.contains("IBKR_OAUTH_ENCRYPTION_KEY"));
    assert!(!env.contains("PRIVATE KEY"));
}

#[test]
fn handshake_injects_the_token_redacts_it_and_caches_it() {
    let (fx, server) = setup();

    let out = fx.lst_exec(&server, &[], &[]).output().unwrap();
    server.assert_no_failures();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_of(&out);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let (lst, lst_sig) = server.last();

    assert!(
        stdout.contains(&format!("IBKR_CHILD_SIG:{lst_sig}:END")),
        "child did not get the server's token:\n{stdout}"
    );
    assert!(
        !stdout.contains(&lst) && !stderr.contains(&lst),
        "LST leaked"
    );
    assert!(
        stdout.contains("IBKR_CHILD_LST:<vault:IBKR_OAUTH_LST>:END"),
        "{stdout}"
    );
    for name in [
        "IBKR_OAUTH_LST_EXPIRES_MS",
        "IBKR_OAUTH_CONSUMER_KEY",
        "IBKR_OAUTH_ACCESS_TOKEN",
        "IBKR_OAUTH_REALM",
        "IBKR_OAUTH_BASE_URL",
    ] {
        assert!(
            stdout.contains(&format!("IBKR_CHILD_SET:{name}:true")),
            "{name} unset"
        );
        assert!(
            stderr.contains(&format!("IBKR_CHILD_ENV:{name}=<vault:{name}>:END")),
            "{name} not redacted:\n{stderr}"
        );
    }
    assert!(!stderr.contains(ACCESS_TOKEN) && !stdout.contains(ACCESS_TOKEN));
    assert_eq!(server.requests(), 1);

    // Cached: no second handshake, same token.
    let out = fx.lst_exec(&server, &[], &[]).output().unwrap();
    assert!(out.status.success());
    assert!(stdout_of(&out).contains(&format!("IBKR_CHILD_SIG:{lst_sig}:END")));
    assert_eq!(server.requests(), 1, "the cached token was not reused");

    // --refresh forces a new one.
    let out = fx.lst_exec(&server, &["--refresh"], &[]).output().unwrap();
    assert!(out.status.success());
    assert_eq!(server.requests(), 2);
    let (_, new_sig) = server.last();
    assert!(stdout_of(&out).contains(&format!("IBKR_CHILD_SIG:{new_sig}:END")));

    let vault = std::fs::read(fx.home.path().join("vault.json")).unwrap();
    let (lst, _) = server.last();
    assert!(
        !String::from_utf8_lossy(&vault).contains(&lst),
        "LST stored in clear"
    );
}

#[test]
fn a_rejected_token_is_dropped_once_and_never_retried() {
    let (fx, server) = setup();
    fx.lst_exec(&server, &[], &[]).assert().success();
    assert_eq!(server.requests(), 1);

    fx.lst_exec(&server, &[], &[("HV_TEST_IBKR_EXIT", "77")])
        .assert()
        .code(77)
        .stderr(predicate::str::contains(
            "dropped the cached live session token",
        ));
    assert_eq!(server.requests(), 1, "a rejection must not trigger a retry");

    fx.lst_exec(&server, &[], &[]).assert().success();
    assert_eq!(server.requests(), 2, "the next run must mint a new token");

    // Any other failure leaves the cache alone and passes the code through.
    fx.lst_exec(&server, &[], &[("HV_TEST_IBKR_EXIT", "3")])
        .assert()
        .code(3);
    fx.lst_exec(&server, &[], &[]).assert().success();
    assert_eq!(server.requests(), 2);
}

#[test]
fn a_token_that_fails_validation_is_refused_and_the_child_never_runs() {
    let (fx, server) = setup();
    server.state.bad_signature.store(true, Ordering::SeqCst);
    let out = fx.lst_exec(&server, &[], &[]).output().unwrap();
    server.assert_no_failures();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refusing"), "{stderr}");
    assert!(
        !stdout_of(&out).contains("IBKR_CHILD"),
        "child ran with a bad token"
    );
    let (lst, _) = server.last();
    assert!(!stderr.contains(&lst));

    // Nothing was cached: the next run goes back to the server.
    server.state.bad_signature.store(false, Ordering::SeqCst);
    fx.lst_exec(&server, &[], &[]).assert().success();
    assert_eq!(server.requests(), 2);
}

#[test]
fn an_http_error_reports_the_status_without_credentials() {
    let fx = Fixture::new();
    fx.keygen();
    fx.store_portal_values();
    // A server holding a different signature key rejects every request.
    let other = ibkr::generate_rsa_key().unwrap();
    let server = MockIbkr::start("00".into(), other.public_pem);
    let out = fx.lst_exec(&server, &[], &[]).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("HTTP 401"), "{stderr}");
    assert!(!stderr.contains(ACCESS_TOKEN));
}

#[test]
fn printing_the_token_needs_a_terminal() {
    let (fx, server) = setup();
    fx.lst_cmd(&server, &[])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "refuses to run with stdout or stderr redirected",
        ));
    assert_eq!(server.requests(), 0);
}

#[test]
fn missing_portal_values_name_the_key_to_set() {
    let fx = Fixture::new();
    fx.keygen();
    fx.cmd()
        .args([
            "ibkr-oauth",
            "live-session-token",
            "--prefix",
            "myapp/",
            "--",
            "true",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("myapp/ibkr_oauth_consumer_key"));
}
