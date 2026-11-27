#!/usr/bin/env bash
# Build release binaries on this machine. Usage: scripts/release.sh <tag> <outdir>
# Produces tar.gz (Linux) and zip (Windows) archives plus SHA256SUMS in <outdir>.
# Needs: rustup targets x86_64-unknown-linux-musl and x86_64-pc-windows-gnu,
# cross (docker) for the musl build, mingw-w64 (x86_64-w64-mingw32-gcc), libtss2-dev (for the -tpm2 build), python3.
# No macOS build: it cannot be produced on Linux without an SDK.
set -euo pipefail
cd "$(dirname "$0")/.."
TAG=${1:?tag, e.g. v0.1.0}
OUT=$(realpath -m "${2:?output dir}")
[ -z "$(git status --porcelain)" ] || { echo "FAIL: dirty tree"; exit 1; }
mkdir -p "$OUT"

pack() { # target suffix features...
    local target=$1 suffix=$2; shift 2
    local name="hearth-vault-$TAG-$target$suffix" exe=hearth-vault
    [[ $target == *windows* ]] && exe=hearth-vault.exe
    local build=cargo
    [[ $target == *musl* ]] && build=cross  # no musl gcc on the host; cross builds in a container
    $build build --release --locked --target "$target" "$@"
    local files=("target/$target/release/$exe" README.md SECURITY.md MIGRATING.md LICENSE-MIT LICENSE-APACHE)
    if [[ $target == *windows* ]]; then
        python3 -I - "$OUT/$name.zip" "$name" "${files[@]}" <<'PY'
import sys, os, zipfile
out, name, *files = sys.argv[1:]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        z.write(f, f"{name}/{os.path.basename(f)}")
PY
    else
        tar -czf "$OUT/$name.tar.gz" --transform "s,.*/,$name/," --transform "s,^\([A-Z]\),$name/\1," "${files[@]}"
        "target/$target/release/$exe" --version
    fi
}

pack x86_64-unknown-linux-gnu ""
pack x86_64-unknown-linux-gnu -tpm2 --features tpm2
pack x86_64-unknown-linux-musl ""
pack x86_64-pc-windows-gnu ""

(cd "$OUT" && sha256sum *.tar.gz *.zip > SHA256SUMS)
echo "built into $OUT"
