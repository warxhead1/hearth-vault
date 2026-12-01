//! Interactive Brokers Web API OAuth 1.0a: key generation and the live
//! session token (LST) handshake.
//!
//! Every private input -- the RSA signature key, the RSA encryption key, the
//! access token secret, the decrypted "prepend" and the Diffie-Hellman
//! exponent -- exists only inside this process. The only derived value that
//! leaves it is the live session token itself, and the caller decides where
//! that goes (a redacted child environment, or a TTY).
//!
//! The protocol follows IBKR's first-party OAuth 1.0a flow:
//!
//! 1. `prepend` = hex(RSA-PKCS#1-v1.5-decrypt(base64(access token secret)))
//! 2. `challenge` = hex(2^a mod p) for a fresh 256-bit `a`
//! 3. POST `<base>/oauth/live_session_token`, signed RSA-SHA256 over
//!    `prepend + "POST&" + quote_plus(url) + "&" + quote_plus(sorted params)`
//! 4. `K` = B^a mod p as big-endian two's-complement bytes;
//!    `LST` = base64(HMAC-SHA1(K, bytes(prepend)))
//! 5. the response's `live_session_token_signature` must equal
//!    hex(HMAC-SHA1(LST, consumer key)), or the token is refused.

use std::collections::BTreeMap;

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crypto_bigint::{BoxedUint, Odd};
use rsa::PrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::sha2::Sha256;
use zeroize::Zeroizing;

use crate::redact::Redactor;

/// IBKR's production Web API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.ibkr.com/v1/api";
/// The realm for a first-party consumer; `test_realm` is for IBKR's TESTCONS.
pub const DEFAULT_REALM: &str = "limited_poa";
/// Path of the LST endpoint below the base URL.
pub const LST_ENDPOINT: &str = "oauth/live_session_token";
/// Diffie-Hellman generator IBKR's flow uses.
pub const DH_GENERATOR: u8 = 2;
/// Bits in a generated RSA key and a generated DH prime.
pub const KEY_BITS: usize = 2048;
/// A cached LST is reused only while at least this much lifetime remains.
pub const CACHE_MIN_REMAINING_MS: i64 = 60 * 60 * 1000;
/// Exit code a child run under `live-session-token -- <cmd>` returns to say
/// IBKR rejected the token: the cached LST is dropped, nothing is retried.
pub const LST_REJECTED_EXIT_CODE: i32 = 77;

/// Vault key names, appended to the operator's prefix.
pub const KEY_SIGNATURE: &str = "ibkr_oauth_signature_key";
pub const KEY_ENCRYPTION: &str = "ibkr_oauth_encryption_key";
pub const KEY_DH_PRIME: &str = "ibkr_oauth_dh_prime";
pub const KEY_CONSUMER_KEY: &str = "ibkr_oauth_consumer_key";
pub const KEY_ACCESS_TOKEN: &str = "ibkr_oauth_access_token";
pub const KEY_ACCESS_TOKEN_SECRET: &str = "ibkr_oauth_access_token_secret";
pub const KEY_LST_CACHE: &str = "ibkr_oauth_lst_cache";

/// Environment the `-- <cmd>` child receives. A fixed contract for consumers.
pub const ENV_LST: &str = "IBKR_OAUTH_LST";
pub const ENV_LST_EXPIRES_MS: &str = "IBKR_OAUTH_LST_EXPIRES_MS";
pub const ENV_CONSUMER_KEY: &str = "IBKR_OAUTH_CONSUMER_KEY";
pub const ENV_ACCESS_TOKEN: &str = "IBKR_OAUTH_ACCESS_TOKEN";
pub const ENV_REALM: &str = "IBKR_OAUTH_REALM";
pub const ENV_BASE_URL: &str = "IBKR_OAUTH_BASE_URL";

// ── encoding helpers ────────────────────────────────────────────────────

/// Lowercase hex, two digits per byte.
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode hex (either case). An odd length is read as if it had a leading
/// `0`, which is how Python's `int(s, 16)` reads IBKR's unpadded values.
pub fn hex_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    let s = s.trim();
    let digits: Vec<u8> = if s.len() % 2 == 1 {
        std::iter::once(b'0').chain(s.bytes()).collect()
    } else {
        s.bytes().collect()
    };
    let nibble = |c: u8| -> anyhow::Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => bail!("not a hex string"),
        }
    };
    digits
        .chunks(2)
        .map(|pair| Ok((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

/// Python's `urllib.parse.quote_plus`: everything but `A-Za-z0-9_.-~` is
/// percent-encoded (uppercase), and a space becomes `+`.
pub fn quote_plus(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Minimal big-endian bytes of `x`, with a leading `0x00` when the top bit
/// of the first byte is set (ibind's `to_byte_array`, the DER INTEGER
/// content rule). Zero encodes as a single `0x00`.
pub fn twos_complement_bytes(x: &BoxedUint) -> Zeroizing<Vec<u8>> {
    let trimmed = Zeroizing::new(x.to_be_bytes_trimmed_vartime().into_vec());
    let mut out = Zeroizing::new(Vec::with_capacity(trimmed.len() + 1));
    if trimmed.first().is_none_or(|b| b & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(&trimmed);
    out
}

/// Python's `hex(x)[2:]`: lowercase, no leading zeros.
fn uint_to_hex(x: &BoxedUint) -> String {
    let bytes = x.to_be_bytes_trimmed_vartime();
    let hex = hex_encode(&bytes);
    let trimmed = hex.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parse unpadded hex into a `BoxedUint` of exactly `precision` bits.
fn uint_from_hex(s: &str, precision: u32) -> anyhow::Result<BoxedUint> {
    let bytes = Zeroizing::new(hex_decode(s)?);
    uint_from_be(&bytes, precision)
}

fn uint_from_be(bytes: &[u8], precision: u32) -> anyhow::Result<BoxedUint> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let significant = &bytes[start..];
    let width = (precision / 8) as usize;
    if significant.len() > width {
        bail!("number is wider than {precision} bits");
    }
    let mut padded = Zeroizing::new(vec![0u8; width]);
    padded[width - significant.len()..].copy_from_slice(significant);
    BoxedUint::from_be_slice(&padded, precision).map_err(|e| anyhow!("bad integer encoding: {e:?}"))
}

fn round_up_to_limbs(bits: u32) -> u32 {
    bits.div_ceil(64) * 64
}

// ── RSA ─────────────────────────────────────────────────────────────────

/// Parse a PKCS#8 (`PRIVATE KEY`) or PKCS#1 (`RSA PRIVATE KEY`) PEM. Errors
/// never quote the input.
pub fn parse_private_key(pem: &str) -> anyhow::Result<PrivateKey> {
    let key = if pem.contains("BEGIN RSA PRIVATE KEY") {
        PrivateKey::from_pkcs1_pem(pem).map_err(|_| anyhow!("not a valid PKCS#1 RSA key"))?
    } else {
        PrivateKey::from_pkcs8_pem(pem).map_err(|_| anyhow!("not a valid PKCS#8 RSA key"))?
    };
    Ok(key)
}

/// Step 1: decrypt the access token secret with the encryption key and
/// return the plaintext as lowercase hex (the "prepend").
pub fn decrypt_prepend(
    access_token_secret_b64: &str,
    encryption_key_pem: &str,
) -> anyhow::Result<Zeroizing<String>> {
    let compact: String = access_token_secret_b64
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let ciphertext = STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| anyhow!("the access token secret is not base64"))?;
    let key = parse_private_key(encryption_key_pem).context("encryption key")?;
    // A ciphertext made for another key does not always fail here (rsa uses
    // implicit rejection); the LST signature check in `finish_handshake`
    // refuses the result instead.
    let plaintext = Zeroizing::new(key.pkcs1v15_decrypt(&ciphertext).map_err(|_| {
        anyhow!("the access token secret does not decrypt with the stored encryption key")
    })?);
    Ok(Zeroizing::new(hex_encode(&plaintext)))
}

/// Step 3's signature: RSASSA-PKCS1-v1_5 over SHA-256, base64, then
/// `quote_plus` (the header carries it percent-encoded).
pub fn rsa_sha256_signature(base_string: &str, signature_key_pem: &str) -> anyhow::Result<String> {
    let key = parse_private_key(signature_key_pem).context("signature key")?;
    let sig = key
        .pkcs1v15_sign::<Sha256>(base_string.as_bytes())
        .map_err(|e| anyhow!("RSA signing failed: {e}"))?;
    Ok(quote_plus(&STANDARD.encode(sig)))
}

// ── OAuth request ───────────────────────────────────────────────────────

/// The OAuth signature base string, with `prepend` in front.
pub fn base_string(
    method: &str,
    url: &str,
    params: &BTreeMap<String, String>,
    prepend: &str,
) -> String {
    let joined = params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    format!(
        "{prepend}{method}&{}&{}",
        quote_plus(url),
        quote_plus(&joined)
    )
}

/// `OAuth realm="<realm>", k1="v1", k2="v2", ...` with keys sorted.
pub fn authorization_header(params: &BTreeMap<String, String>, realm: &str) -> String {
    let pairs = params
        .iter()
        .map(|(k, v)| format!("{k}=\"{v}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("OAuth realm=\"{realm}\", {pairs}")
}

/// Inputs to one signed LST request.
pub struct LstRequestParams<'a> {
    pub url: &'a str,
    pub realm: &'a str,
    pub consumer_key: &'a str,
    pub access_token: &'a str,
    pub nonce: &'a str,
    pub timestamp: &'a str,
    pub dh_challenge: &'a str,
    pub prepend: &'a str,
}

/// Build the `Authorization` header for the LST request.
pub fn lst_authorization(
    p: &LstRequestParams<'_>,
    signature_key_pem: &str,
) -> anyhow::Result<String> {
    let mut params = BTreeMap::new();
    params.insert("oauth_consumer_key".to_string(), p.consumer_key.to_string());
    params.insert("oauth_nonce".to_string(), p.nonce.to_string());
    params.insert(
        "oauth_signature_method".to_string(),
        "RSA-SHA256".to_string(),
    );
    params.insert("oauth_timestamp".to_string(), p.timestamp.to_string());
    params.insert("oauth_token".to_string(), p.access_token.to_string());
    params.insert(
        "diffie_hellman_challenge".to_string(),
        p.dh_challenge.to_string(),
    );
    let base = Zeroizing::new(base_string("POST", p.url, &params, p.prepend));
    let signature = rsa_sha256_signature(&base, signature_key_pem)?;
    params.insert("oauth_signature".to_string(), signature);
    Ok(authorization_header(&params, p.realm))
}

/// `<base>/oauth/live_session_token`, tolerating a trailing `/` on `base`.
pub fn lst_url(base_url: &str) -> String {
    format!("{}/{LST_ENDPOINT}", base_url.trim_end_matches('/'))
}

/// 16 characters from `[A-Za-z0-9]`, as ibind's nonce.
pub fn generate_nonce() -> anyhow::Result<String> {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"; // hearth-vault:allow gitleaks:allow (nonce alphabet)
    let mut out = String::with_capacity(16);
    while out.len() < 16 {
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).map_err(|e| anyhow!("system RNG failed: {e}"))?;
        // Rejection sampling keeps every character equally likely.
        for b in buf {
            if (b as usize) < CHARS.len() * 4 && out.len() < 16 {
                out.push(CHARS[b as usize % CHARS.len()] as char);
            }
        }
    }
    Ok(out)
}

// ── Diffie-Hellman ──────────────────────────────────────────────────────

/// A DH group with generator 2 over the operator's registered prime.
pub struct DhGroup {
    p: Odd<BoxedUint>,
    precision: u32,
}

impl DhGroup {
    /// Parse the hex prime stored in the vault. Refuses anything under 2048
    /// bits or even.
    pub fn from_hex(prime_hex: &str) -> anyhow::Result<Self> {
        let bytes = hex_decode(prime_hex).context("DH prime")?;
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
        let precision = round_up_to_limbs(((bytes.len() - first) * 8) as u32).max(64);
        let n = uint_from_be(&bytes, precision)?;
        if n.bit_width() < KEY_BITS as u32 {
            bail!(
                "the DH prime has {} bits; at least {KEY_BITS} required",
                n.bit_width()
            );
        }
        let p = Option::from(Odd::new(n)).ok_or_else(|| anyhow!("the DH prime is even"))?;
        Ok(Self { p, precision })
    }

    pub fn prime(&self) -> &BoxedUint {
        &self.p
    }

    /// Step 2: hex(2^random mod p), unpadded.
    pub fn challenge(&self, random: &BoxedUint) -> String {
        let g = uint_from_be(&[DH_GENERATOR], self.precision).expect("2 fits any DH precision");
        uint_to_hex(&g.pow_mod(random, &self.p))
    }

    /// Step 4's `K` = response^random mod p. Refuses a response outside
    /// (1, p-1), which would force `K` to a known value.
    pub fn shared_secret(
        &self,
        random: &BoxedUint,
        response_hex: &str,
    ) -> anyhow::Result<BoxedUint> {
        let b = uint_from_hex(response_hex, self.precision)
            .context("diffie_hellman_response is not a number below the DH prime")?;
        let one = uint_from_be(&[1], self.precision)?;
        let p_minus_one = self.p.as_ref().wrapping_sub(&one);
        if b <= one || b >= p_minus_one {
            bail!("diffie_hellman_response is out of range; refusing the handshake");
        }
        Ok(b.pow_mod(random, &self.p))
    }
}

/// A fresh 256-bit DH exponent.
pub fn random_exponent() -> anyhow::Result<BoxedUint> {
    let mut buf = Zeroizing::new([0u8; 32]);
    getrandom::fill(buf.as_mut()).map_err(|e| anyhow!("system RNG failed: {e}"))?;
    uint_from_be(buf.as_ref(), 256)
}

/// Parse a DH exponent given as hex (test vectors use fixed exponents).
pub fn exponent_from_hex(hex: &str) -> anyhow::Result<BoxedUint> {
    uint_from_hex(hex, 256)
}

// ── live session token ──────────────────────────────────────────────────

/// Step 4: base64(HMAC-SHA1(key = K bytes, msg = bytes(prepend))).
pub fn compute_lst(
    shared_secret: &BoxedUint,
    prepend_hex: &str,
) -> anyhow::Result<Zeroizing<String>> {
    let k = twos_complement_bytes(shared_secret);
    let msg = Zeroizing::new(hex_decode(prepend_hex).context("prepend")?);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &k);
    let tag = ring::hmac::sign(&key, &msg);
    Ok(Zeroizing::new(STANDARD.encode(tag.as_ref())))
}

/// Step 5: true when `signature_hex` == hex(HMAC-SHA1(base64decode(lst),
/// consumer_key)). Compared in constant time.
pub fn validate_lst(lst_b64: &str, signature_hex: &str, consumer_key: &str) -> bool {
    let Ok(key_bytes) = STANDARD.decode(lst_b64.as_bytes()) else {
        return false;
    };
    let key_bytes = Zeroizing::new(key_bytes);
    let Ok(expected) = hex_decode(signature_hex) else {
        return false;
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key_bytes);
    ring::hmac::verify(&key, consumer_key.as_bytes(), &expected).is_ok()
}

/// A validated live session token and its expiry (milliseconds since the
/// Unix epoch, as IBKR reports it).
pub struct LiveSessionToken {
    pub token: Zeroizing<String>,
    pub expires_ms: i64,
}

/// Everything the handshake reads from the vault.
pub struct Credentials<'a> {
    pub consumer_key: &'a str,
    pub access_token: &'a str,
    pub access_token_secret: &'a str,
    pub signature_key_pem: &'a str,
    pub encryption_key_pem: &'a str,
    pub dh_prime_hex: &'a str,
}

/// The server's answer, before it is checked.
#[derive(Debug)]
pub struct LstResponse {
    pub dh_response: String,
    pub signature: String,
    pub expires_ms: i64,
}

/// Parse the LST endpoint's JSON body.
pub fn parse_lst_response(body: &[u8]) -> anyhow::Result<LstResponse> {
    let v: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| anyhow!("the live_session_token response is not JSON"))?;
    let field = |name: &str| -> anyhow::Result<String> {
        v.get(name)
            .and_then(|x| x.as_str())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("the live_session_token response has no `{name}`"))
    };
    let expires_ms = match v.get("live_session_token_expiration") {
        Some(serde_json::Value::Number(n)) => n.as_i64(),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
    .ok_or_else(|| {
        anyhow!("the live_session_token response has no `live_session_token_expiration`")
    })?;
    Ok(LstResponse {
        dh_response: field("diffie_hellman_response")?,
        signature: field("live_session_token_signature")?,
        expires_ms,
    })
}

/// Steps 4 and 5 given the server's response: derive the LST and refuse it
/// unless the server's signature matches.
pub fn finish_handshake(
    group: &DhGroup,
    random: &BoxedUint,
    prepend_hex: &str,
    consumer_key: &str,
    resp: &LstResponse,
) -> anyhow::Result<LiveSessionToken> {
    let k = group.shared_secret(random, &resp.dh_response)?;
    let token = compute_lst(&k, prepend_hex)?;
    if !validate_lst(&token, &resp.signature, consumer_key) {
        bail!(
            "the live session token does not match IBKR's live_session_token_signature; \
             refusing it (wrong consumer key, access token secret, or DH prime)"
        );
    }
    Ok(LiveSessionToken {
        token,
        expires_ms: resp.expires_ms,
    })
}

/// Run the whole handshake against `base_url`.
pub fn request_live_session_token(
    creds: &Credentials<'_>,
    base_url: &str,
    realm: &str,
) -> anyhow::Result<LiveSessionToken> {
    let group = DhGroup::from_hex(creds.dh_prime_hex)?;
    let random = random_exponent()?;
    let challenge = group.challenge(&random);
    let prepend = decrypt_prepend(creds.access_token_secret, creds.encryption_key_pem)?;
    let url = lst_url(base_url);
    let nonce = generate_nonce()?;
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let authorization = Zeroizing::new(lst_authorization(
        &LstRequestParams {
            url: &url,
            realm,
            consumer_key: creds.consumer_key,
            access_token: creds.access_token,
            nonce: &nonce,
            timestamp: &timestamp,
            dh_challenge: &challenge,
            prepend: &prepend,
        },
        creds.signature_key_pem,
    )?);

    let client = reqwest::blocking::Client::builder()
        .user_agent("hearth-vault/ibkr-oauth")
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let resp = client
        .post(&url)
        .header("Authorization", authorization.as_str())
        .header("Accept", "*/*")
        .body(Vec::new())
        .send()
        .map_err(|e| {
            anyhow!(
                "IBKR live_session_token request failed: {}",
                e.without_url()
            )
        })?;
    let status = resp.status();
    let body = resp.bytes()?;
    if !status.is_success() {
        let scrubbed = scrub_error_body(&body, creds, &prepend);
        bail!("IBKR live_session_token request failed: HTTP {status}: {scrubbed}");
    }
    let parsed = parse_lst_response(&body)?;
    finish_handshake(&group, &random, &prepend, creds.consumer_key, &parsed)
}

/// An error body, with every credential the request carried redacted and
/// cut to 300 bytes, so a server echo cannot put one on stderr.
fn scrub_error_body(body: &[u8], creds: &Credentials<'_>, prepend: &str) -> String {
    let redactor = Redactor::new([
        ("CONSUMER_KEY", creds.consumer_key.as_bytes()),
        ("ACCESS_TOKEN", creds.access_token.as_bytes()),
        ("ACCESS_TOKEN_SECRET", creds.access_token_secret.as_bytes()),
        ("PREPEND", prepend.as_bytes()),
    ]);
    let cleaned = redactor.stream().process(body, true);
    let mut text = String::from_utf8_lossy(&cleaned).into_owned();
    if text.len() > 300 {
        let mut cut = 300;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("...");
    }
    text
}

// ── LST cache ───────────────────────────────────────────────────────────

/// Ties a cached LST to the credentials and endpoint that minted it, so a
/// rotated access token or another realm never reuses it.
pub fn cache_binding(
    consumer_key: &str,
    access_token: &str,
    realm: &str,
    base_url: &str,
) -> String {
    let mut h = blake3::Hasher::new();
    for part in [
        consumer_key,
        access_token,
        realm,
        base_url.trim_end_matches('/'),
    ] {
        h.update(part.as_bytes());
        h.update(&[0]);
    }
    h.finalize().to_hex().to_string()
}

/// Serialise a token for the vault cache entry.
pub fn encode_cache(lst: &LiveSessionToken, binding: &str) -> Zeroizing<String> {
    Zeroizing::new(
        serde_json::json!({
            "lst": lst.token.as_str(),
            "expires_ms": lst.expires_ms,
            "binding": binding,
        })
        .to_string(),
    )
}

/// A cached token, if it belongs to `binding` and outlives `now_ms` by at
/// least [`CACHE_MIN_REMAINING_MS`].
pub fn decode_cache(raw: &str, binding: &str, now_ms: i64) -> Option<LiveSessionToken> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    if v.get("binding")?.as_str()? != binding {
        return None;
    }
    let expires_ms = v.get("expires_ms")?.as_i64()?;
    if expires_ms - now_ms < CACHE_MIN_REMAINING_MS {
        return None;
    }
    let token = Zeroizing::new(v.get("lst")?.as_str()?.to_string());
    Some(LiveSessionToken { token, expires_ms })
}

// ── key generation ──────────────────────────────────────────────────────

/// An RSA key pair as PEM: the private half for the vault, the public half
/// for IBKR's portal.
pub struct GeneratedKey {
    pub private_pem: Zeroizing<String>,
    pub public_pem: String,
}

/// A fresh RSA-2048 key: PKCS#8 private, SubjectPublicKeyInfo public (the
/// same files `openssl genrsa` / `openssl rsa -pubout` produce).
pub fn generate_rsa_key() -> anyhow::Result<GeneratedKey> {
    let key = PrivateKey::new(&mut getrandom::SysRng, KEY_BITS)
        .map_err(|e| anyhow!("RSA key generation failed: {e}"))?;
    let private_pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| anyhow!("PKCS#8 encoding failed: {e}"))?;
    let public_pem = key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| anyhow!("public key encoding failed: {e}"))?;
    Ok(GeneratedKey {
        private_pem: Zeroizing::new(private_pem.to_string()),
        public_pem,
    })
}

/// A fresh 2048-bit safe prime (`(p-1)/2` also prime), as `openssl dhparam`
/// makes. Takes tens of seconds.
pub fn generate_dh_prime() -> BoxedUint {
    let mut rng = rsa::rand_core::UnwrapErr(getrandom::SysRng);
    crypto_primes::random_prime(&mut rng, crypto_primes::Flavor::Safe, KEY_BITS as u32)
}

/// Prime as the hex string stored in the vault.
pub fn prime_hex(p: &BoxedUint) -> String {
    uint_to_hex(p)
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
}

/// PKCS#3 `DHParameter ::= SEQUENCE { prime INTEGER, base INTEGER }` as a
/// `DH PARAMETERS` PEM, the format `openssl dhparam` writes.
pub fn dhparam_pem(p: &BoxedUint) -> anyhow::Result<String> {
    let mut body = Vec::new();
    for int in [twos_complement_bytes(p), Zeroizing::new(vec![DH_GENERATOR])] {
        body.push(0x02);
        der_len(int.len(), &mut body);
        body.extend_from_slice(&int);
    }
    let mut der = vec![0x30];
    der_len(body.len(), &mut der);
    der.extend_from_slice(&body);
    pem_rfc7468::encode_string("DH PARAMETERS", pem_rfc7468::LineEnding::LF, &der)
        .map_err(|e| anyhow!("PEM encoding failed: {e}"))
}

fn der_read<'a>(input: &mut &'a [u8], tag: u8) -> anyhow::Result<&'a [u8]> {
    let malformed = || anyhow!("malformed DH PARAMETERS");
    let (&t, rest) = input.split_first().ok_or_else(malformed)?;
    if t != tag {
        return Err(malformed());
    }
    let (&first, mut rest) = rest.split_first().ok_or_else(malformed)?;
    let len = if first < 0x80 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return Err(malformed());
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        rest = &rest[n..];
        len
    };
    if rest.len() < len {
        return Err(malformed());
    }
    let (value, tail) = rest.split_at(len);
    *input = tail;
    Ok(value)
}

/// Read the prime out of a `DH PARAMETERS` PEM; the generator must be 2.
pub fn parse_dhparam_pem(pem: &str) -> anyhow::Result<String> {
    let (label, der) =
        pem_rfc7468::decode_vec(pem.as_bytes()).map_err(|e| anyhow!("not a PEM file: {e}"))?;
    if label != "DH PARAMETERS" {
        bail!("expected a `DH PARAMETERS` PEM, found `{label}`");
    }
    let mut outer = der.as_slice();
    let mut seq = der_read(&mut outer, 0x30)?;
    let p = der_read(&mut seq, 0x02)?;
    let g = der_read(&mut seq, 0x02)?;
    if g != [DH_GENERATOR] {
        bail!("the DH generator must be {DH_GENERATOR}");
    }
    let hex = hex_encode(p);
    let hex = hex.trim_start_matches('0').to_string();
    DhGroup::from_hex(&hex)?;
    Ok(hex)
}

#[cfg(test)]
#[path = "ibkr_test_vectors.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    use super::vectors as v;
    use super::*;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::pkcs1v15::Pkcs1v15Encrypt;
    use rsa::pkcs8::DecodePublicKey;

    fn test_key(p: &str, q: &str) -> PrivateKey {
        let p = uint_from_hex(p, 1024).unwrap();
        let q = uint_from_hex(q, 1024).unwrap();
        let e = uint_from_be(&v::RSA_E.to_be_bytes(), 64).unwrap();
        PrivateKey::from_p_q(p, q, e).unwrap()
    }

    fn pem(key: &PrivateKey) -> Zeroizing<String> {
        Zeroizing::new(key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string())
    }

    fn sig_pem() -> Zeroizing<String> {
        pem(&test_key(v::SIG_P, v::SIG_Q))
    }

    fn enc_pem() -> Zeroizing<String> {
        pem(&test_key(v::ENC_P, v::ENC_Q))
    }

    fn group() -> DhGroup {
        DhGroup::from_hex(v::DH_PRIME).unwrap()
    }

    #[test]
    fn quote_plus_matches_python() {
        assert_eq!(quote_plus("a b+c/d=e"), "a+b%2Bc%2Fd%3De");
        assert_eq!(quote_plus("AZaz09_.-~"), "AZaz09_.-~");
        assert_eq!(
            quote_plus("https://api.ibkr.com/z?q"),
            "https%3A%2F%2Fapi.ibkr.com%2Fz%3Fq"
        );
    }

    #[test]
    fn hex_round_trips_and_pads_odd_lengths() {
        assert_eq!(hex_decode("abc").unwrap(), vec![0x0a, 0xbc]);
        assert_eq!(hex_encode(&[0x00, 0xff, 0x10]), "00ff10");
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn twos_complement_bytes_matches_to_byte_array() {
        for (value, want) in v::TO_BYTE_ARRAY {
            let x = uint_from_be(&value.to_be_bytes(), 64).unwrap();
            assert_eq!(
                hex_encode(&twos_complement_bytes(&x)),
                *want,
                "value {value}"
            );
        }
    }

    #[test]
    fn prepend_decrypts_the_access_token_secret() {
        let prepend = decrypt_prepend(v::ACCESS_TOKEN_SECRET, &enc_pem()).unwrap();
        assert_eq!(prepend.as_str(), v::PREPEND);
    }

    #[test]
    fn prepend_accepts_a_pkcs1_encryption_key() {
        let key = test_key(v::ENC_P, v::ENC_Q);
        let pkcs1 = key.to_pkcs1_pem(LineEnding::LF).unwrap();
        let prepend = decrypt_prepend(v::ACCESS_TOKEN_SECRET, &pkcs1).unwrap();
        assert_eq!(prepend.as_str(), v::PREPEND);
    }

    /// rsa 0.10 uses implicit rejection: a wrong key yields a pseudo-random
    /// plaintext rather than an error, so the handshake's signature check is
    /// what catches it.
    #[test]
    fn prepend_from_the_wrong_key_is_not_the_secret() {
        let wrong = decrypt_prepend(v::ACCESS_TOKEN_SECRET, &sig_pem()).unwrap();
        assert_ne!(wrong.as_str(), v::PREPEND);
        assert!(decrypt_prepend("not base64!", &enc_pem()).is_err());
    }

    #[test]
    fn challenge_matches_reference() {
        let g = group();
        for case in &v::CASES {
            let a = exponent_from_hex(case.dh_random).unwrap();
            assert_eq!(g.challenge(&a), case.dh_challenge);
        }
    }

    #[test]
    fn base_string_matches_reference() {
        let mut params = BTreeMap::new();
        params.insert("oauth_consumer_key".into(), v::CONSUMER_KEY.into());
        params.insert("oauth_nonce".into(), v::NONCE.into());
        params.insert("oauth_signature_method".into(), "RSA-SHA256".into());
        params.insert("oauth_timestamp".into(), v::TIMESTAMP.into());
        params.insert("oauth_token".into(), v::ACCESS_TOKEN.into());
        params.insert(
            "diffie_hellman_challenge".into(),
            v::CASES[0].dh_challenge.into(),
        );
        assert_eq!(
            base_string("POST", v::URL, &params, v::PREPEND),
            v::BASE_STRING
        );
    }

    #[test]
    fn rsa_signature_matches_reference() {
        assert_eq!(
            rsa_sha256_signature(v::BASE_STRING, &sig_pem()).unwrap(),
            v::SIGNATURE
        );
    }

    #[test]
    fn authorization_header_matches_reference() {
        let header = lst_authorization(
            &LstRequestParams {
                url: v::URL,
                realm: v::REALM,
                consumer_key: v::CONSUMER_KEY,
                access_token: v::ACCESS_TOKEN,
                nonce: v::NONCE,
                timestamp: v::TIMESTAMP,
                dh_challenge: v::CASES[0].dh_challenge,
                prepend: v::PREPEND,
            },
            &sig_pem(),
        )
        .unwrap();
        assert_eq!(header, v::AUTHORIZATION);
    }

    #[test]
    fn shared_secret_bytes_match_reference_with_and_without_top_bit() {
        let g = group();
        let mut seen = [false, false];
        for case in &v::CASES {
            let a = exponent_from_hex(case.dh_random).unwrap();
            let k = g.shared_secret(&a, case.dh_response).unwrap();
            let bytes = twos_complement_bytes(&k);
            assert_eq!(hex_encode(&bytes), case.k_bytes);
            assert_eq!(bytes[0] == 0, case.k_top_bit_pad);
            seen[case.k_top_bit_pad as usize] = true;
        }
        assert_eq!(seen, [true, true], "vectors must cover both encodings");
    }

    #[test]
    fn live_session_token_matches_reference_and_validates() {
        let g = group();
        for case in &v::CASES {
            let a = exponent_from_hex(case.dh_random).unwrap();
            let resp = LstResponse {
                dh_response: case.dh_response.into(),
                signature: case.lst_signature.into(),
                expires_ms: 1,
            };
            let lst = finish_handshake(&g, &a, v::PREPEND, v::CONSUMER_KEY, &resp).unwrap();
            assert_eq!(lst.token.as_str(), case.lst);
            assert!(validate_lst(case.lst, case.lst_signature, v::CONSUMER_KEY));
            assert!(validate_lst(
                case.lst,
                &case.lst_signature.to_uppercase(),
                v::CONSUMER_KEY
            ));
        }
    }

    #[test]
    fn a_mismatched_signature_is_refused() {
        let g = group();
        let case = &v::CASES[0];
        let a = exponent_from_hex(case.dh_random).unwrap();
        assert!(!validate_lst(case.lst, case.lst_signature, "OTHERCONS"));
        assert!(!validate_lst(case.lst, "not-hex", v::CONSUMER_KEY));
        let resp = LstResponse {
            dh_response: case.dh_response.into(),
            signature: v::CASES[1].lst_signature.into(),
            expires_ms: 1,
        };
        let err = finish_handshake(&g, &a, v::PREPEND, v::CONSUMER_KEY, &resp)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("refusing"), "{err}");
        assert!(!err.contains(case.lst));
    }

    #[test]
    fn degenerate_dh_responses_are_refused() {
        let g = group();
        let a = exponent_from_hex(v::CASES[0].dh_random).unwrap();
        let p = uint_to_hex(g.prime());
        let p_minus_one = format!("{}e", &p[..p.len() - 1]);
        let too_wide = "f".repeat(600);
        for bad in [
            "0",
            "1",
            p_minus_one.as_str(),
            p.as_str(),
            too_wide.as_str(),
        ] {
            assert!(
                g.shared_secret(&a, bad).is_err(),
                "accepted a degenerate response"
            );
        }
    }

    #[test]
    fn small_or_even_primes_are_refused() {
        assert!(DhGroup::from_hex("17").is_err());
        let even = format!("{}0", &v::DH_PRIME[..v::DH_PRIME.len() - 1]);
        assert!(DhGroup::from_hex(&even).is_err());
    }

    #[test]
    fn dhparam_pem_round_trips() {
        let pem = dhparam_pem(group().prime()).unwrap();
        assert!(pem.starts_with("-----BEGIN DH PARAMETERS-----\n"));
        assert_eq!(parse_dhparam_pem(&pem).unwrap(), v::DH_PRIME);
        assert!(parse_dhparam_pem(&sig_pem()).is_err());
    }

    #[test]
    fn lst_response_parses_number_or_string_expiry() {
        let r = parse_lst_response(
            br#"{"diffie_hellman_response":"ab","live_session_token_signature":"cd","live_session_token_expiration":1764586400000}"#,
        )
        .unwrap();
        assert_eq!(r.expires_ms, 1_764_586_400_000);
        let r = parse_lst_response(
            br#"{"diffie_hellman_response":"ab","live_session_token_signature":"cd","live_session_token_expiration":"17"}"#,
        )
        .unwrap();
        assert_eq!(r.expires_ms, 17);
        assert!(parse_lst_response(br#"{"diffie_hellman_response":"ab"}"#).is_err());
    }

    #[test]
    fn cache_is_bound_to_credentials_and_needs_an_hour_left() {
        let binding = cache_binding("C", "T", DEFAULT_REALM, DEFAULT_BASE_URL);
        assert_eq!(
            binding,
            cache_binding("C", "T", DEFAULT_REALM, "https://api.ibkr.com/v1/api/")
        );
        let lst = LiveSessionToken {
            token: Zeroizing::new("dG9rZW4=".into()),
            expires_ms: 10 * CACHE_MIN_REMAINING_MS,
        };
        let raw = encode_cache(&lst, &binding);
        let hit = decode_cache(&raw, &binding, 0).unwrap();
        assert_eq!(hit.token.as_str(), "dG9rZW4=");
        assert_eq!(hit.expires_ms, lst.expires_ms);
        let other = cache_binding("C", "T2", DEFAULT_REALM, DEFAULT_BASE_URL);
        assert!(decode_cache(&raw, &other, 0).is_none());
        let late = lst.expires_ms - CACHE_MIN_REMAINING_MS + 1;
        assert!(decode_cache(&raw, &binding, late).is_none());
        assert!(decode_cache(&raw, &binding, late - 1).is_some());
        assert!(decode_cache("not json", &binding, 0).is_none());
    }

    #[test]
    fn generated_keys_round_trip_through_their_pems() {
        let k = generate_rsa_key().unwrap();
        assert!(k.public_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(k.private_pem.starts_with("-----BEGIN PRIVATE KEY-----\n")); // hearth-vault:allow gitleaks:allow (PEM label)
        let public = rsa::PublicKey::from_public_key_pem(&k.public_pem).unwrap();
        let ct = public
            .encrypt(&mut getrandom::SysRng, Pkcs1v15Encrypt, &[7u8; 20])
            .unwrap();
        let prepend = decrypt_prepend(&STANDARD.encode(ct), &k.private_pem).unwrap();
        assert_eq!(prepend.as_str(), hex_encode(&[7u8; 20]));
    }

    #[test]
    fn nonce_is_sixteen_alphanumerics() {
        let n = generate_nonce().unwrap();
        assert_eq!(n.len(), 16);
        assert!(n.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_ne!(n, generate_nonce().unwrap());
    }

    #[test]
    fn lst_url_tolerates_a_trailing_slash() {
        let want = "https://api.ibkr.com/v1/api/oauth/live_session_token";
        assert_eq!(lst_url("https://api.ibkr.com/v1/api/"), want);
        assert_eq!(lst_url("https://api.ibkr.com/v1/api"), want);
    }

    #[test]
    fn error_bodies_are_scrubbed_and_truncated() {
        let creds = Credentials {
            consumer_key: "CONSUMERKEY1",
            access_token: "accesstoken-fixture", // hearth-vault:allow gitleaks:allow (synthetic)
            access_token_secret: "secret-fixture-value", // hearth-vault:allow gitleaks:allow (synthetic)
            signature_key_pem: "",
            encryption_key_pem: "",
            dh_prime_hex: "",
        };
        let body = format!("bad token accesstoken-fixture {}", "x".repeat(400));
        let out = scrub_error_body(body.as_bytes(), &creds, "0102030405060708");
        assert!(!out.contains("accesstoken-fixture"));
        assert!(out.len() < 320);
    }
}
