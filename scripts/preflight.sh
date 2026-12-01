#!/usr/bin/env bash
# The project's only CI gate. There is no hosted CI: this script runs on the
# maintainer's machine as the pre-push hook. macOS Keychain and the Windows
# DACL path are not executed here (Windows is cross-checked below).
#
# Install as a pre-push hook:  git config core.hooksPath .githooks
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> cargo fmt --check"
cargo fmt --check

# --all-targets matters: tests and benches are where dead-code and
# duplicate-attribute errors hide, and CI uses it.
echo "==> cargo clippy --all-targets -D warnings"
cargo clippy --all-targets -- -D warnings

echo "==> cargo clippy --no-default-features"
cargo clippy --all-targets --no-default-features -- -D warnings

# The no-phone-home claim, checked the same way CI checks it: no HTTP client
# in the network-free build, and exactly two outbound hosts in the whole tree:
# api.github.com (github-app-token) and api.ibkr.com (ibkr-oauth).
echo "==> no-network build + egress assertions"
cargo build --quiet --no-default-features --features os-keyring
if cargo tree --no-default-features --features os-keyring -e normal \
    | grep -qE '^[^a-z]*(reqwest|hyper|ureq|curl|isahc) v'; then
    echo "FAIL: an HTTP client is present in the no-network build"; exit 1
fi
hosts=$(grep -rhoE 'https?://[a-zA-Z0-9.-]+' src/ --include='*.rs' --exclude='scan.rs' \
        | grep -vE '://(schemas|www|docs|github)\.' | sed -E 's#^https?://##' | sort -u || true)
if [ "$hosts" != "$(printf 'api.github.com\napi.ibkr.com')" ]; then
    echo "FAIL: expected exactly the outbound hosts api.github.com and api.ibkr.com:"; echo "$hosts"; exit 1
fi

echo "==> cargo test --all-targets"
cargo test --all-targets

echo "==> cargo build --no-default-features"
cargo build --quiet --no-default-features

echo "==> cargo build --features tpm2 (needs libtss2-dev)"
cargo build --quiet --features tpm2

# musl is statically linked, so any dependency that reaches for a C library
# fails here and nowhere else.
if rustup target list --installed | grep -qx x86_64-unknown-linux-musl \
    && command -v x86_64-linux-musl-gcc >/dev/null; then
    echo "==> musl build is static"
    cargo build --quiet --locked --target x86_64-unknown-linux-musl
    bin=target/x86_64-unknown-linux-musl/debug/hearth-vault
    if ldd "$bin" 2>&1 | grep -q '=>'; then
        echo "FAIL: musl build is dynamically linked"; ldd "$bin"; exit 1
    fi
    "$bin" --version
else
    echo "==> SKIP musl build (needs the musl target and x86_64-linux-musl-gcc; scripts/release.sh builds it with cross)"
fi

# Windows has no libsecret and a completely separate ACL path, so it is the
# platform most likely to break from a Linux-only edit. Cross-compiling
# catches type errors there without waiting on a CI runner.
if rustup target list --installed | grep -qx x86_64-pc-windows-gnu; then
    echo "==> cargo clippy --target x86_64-pc-windows-gnu"
    cargo clippy --all-targets --target x86_64-pc-windows-gnu -- -D warnings
else
    echo "==> SKIP windows cross-check (rustup target add x86_64-pc-windows-gnu)"
fi

# A secrets tool that ships a secret is the worst possible bug, so scan with
# our own scanner AND gitleaks -- they have different rule sets, and this repo
# is full of credential-SHAPED test fixtures that must stay non-credentials.
echo "==> self-scan"
cargo run --quiet -- scan . || { echo "FAIL: hearth-vault scan found secrets"; exit 1; }
if command -v gitleaks >/dev/null; then
    echo "==> gitleaks"
    gitleaks detect --no-banner --redact
else
    echo "==> SKIP gitleaks (not installed)"
fi

# The Audit workflow runs this separately from CI, so a green CI run says
# nothing about it. Licenses are the part that bites: a routine dependency
# bump can pull in a new transitive crate under a license we have not
# reviewed, and that fails only here.
if command -v cargo-deny >/dev/null; then
    echo "==> cargo deny check"
    cargo deny check
else
    echo "==> SKIP cargo deny (cargo install cargo-deny --locked)"
fi

echo
echo "preflight OK"
