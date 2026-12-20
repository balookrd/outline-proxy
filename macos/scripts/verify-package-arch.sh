#!/usr/bin/env bash
set -euo pipefail

# Regression tests for macos/scripts/package-dmg.sh architecture handling.
# Simulates an Intel (x86_64) build host to verify:
#   1. --arch universal produces arm64 + x86_64 for BOTH OutlineProxy and outline-client
#      without silently falling back to host-only x86_64.
#   2. --arch universal fails loudly if a binary is missing either required slice.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TMP_ROOT="$(mktemp -d -t outline-pkg-arch-test-XXXXXX)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

setup_fixture() {
    local work="$1"
    mkdir -p "${work}/repo/macos/scripts" "${work}/repo/macos/Resources" "${work}/bin" "${work}/out"

    cp "${REPO_ROOT}/macos/scripts/package-dmg.sh" "${work}/repo/macos/scripts/package-dmg.sh"
    chmod +x "${work}/repo/macos/scripts/package-dmg.sh"
    cp "${REPO_ROOT}/macos/Resources/Info.plist" "${work}/repo/macos/Resources/Info.plist"
    cp "${REPO_ROOT}/macos/Resources/tun-runner.sh" "${work}/repo/macos/Resources/tun-runner.sh"

    cat > "${work}/repo/Cargo.toml" <<'EOF'
[workspace.package]
version = "0.0.1"
EOF

    # Mock cargo: writes a marker file containing the built architecture(s).
    cat > "${work}/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
target=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target) target="$2"; shift 2 ;;
        *) shift ;;
    esac
done
case "${target}" in
    aarch64-apple-darwin)
        mkdir -p target/aarch64-apple-darwin/release
        printf 'ARCHS=arm64\n' > target/aarch64-apple-darwin/release/outline-client
        chmod +x target/aarch64-apple-darwin/release/outline-client
        ;;
    x86_64-apple-darwin)
        mkdir -p target/x86_64-apple-darwin/release
        printf 'ARCHS=x86_64\n' > target/x86_64-apple-darwin/release/outline-client
        chmod +x target/x86_64-apple-darwin/release/outline-client
        ;;
    *)
        mkdir -p target/release
        printf 'ARCHS=%s\n' "${FAKE_HOST_ARCH:-x86_64}" > target/release/outline-client
        chmod +x target/release/outline-client
        ;;
esac
EOF

    # Mock swift: models SwiftPM 6.x layout on macOS (lowercase `release` for --triple,
    # `.build/apple/Products/Release` for multi-arch `--arch arm64 --arch x86_64`).
    cat > "${work}/bin/swift" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
shift # drop "build"
show_bin_path=false
triple=""
arches=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --show-bin-path) show_bin_path=true; shift ;;
        --triple) triple="$2"; shift 2 ;;
        --arch) arches+=("$2"); shift 2 ;;
        -c) shift 2 ;;
        *) shift ;;
    esac
done

if [[ ${#arches[@]} -gt 1 ]]; then
    bin_dir="${PWD}/.build/apple/Products/Release"
    built_archs="${FAKE_SWIFT_UNIVERSAL_ARCHS:-${arches[*]}}"
elif [[ ${#arches[@]} -eq 1 ]]; then
    bin_dir="${PWD}/.build/${arches[0]}-apple-macosx/release"
    built_archs="${arches[0]}"
elif [[ -n "${triple}" ]]; then
    bin_dir="${PWD}/.build/${triple}/release"
    built_archs="${triple%%-*}"
else
    bin_dir="${PWD}/.build/release"
    built_archs="${FAKE_HOST_ARCH:-x86_64}"
fi

if [[ "${show_bin_path}" == "true" ]]; then
    echo "${bin_dir}"
    exit 0
fi

mkdir -p "${bin_dir}"
printf 'ARCHS=%s\n' "${built_archs}" > "${bin_dir}/OutlineProxy"
chmod +x "${bin_dir}/OutlineProxy"
EOF

    # Mock lipo: supports -create and -archs on our marker files.
    cat > "${work}/bin/lipo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
    -create)
        shift
        out=""
        inputs=()
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -output) out="$2"; shift 2 ;;
                *) inputs+=("$1"); shift ;;
            esac
        done
        merged=""
        for f in "${inputs[@]}"; do
            a="$(sed -n 's/^ARCHS=//p' "$f")"
            merged="${merged:+${merged} }${a}"
        done
        printf 'ARCHS=%s\n' "${merged}" > "${out}"
        chmod +x "${out}"
        ;;
    -archs)
        sed -n 's/^ARCHS=//p' "$2"
        ;;
    *)
        echo "unsupported mock lipo args: $*" >&2
        exit 1
        ;;
esac
EOF

    # Mock codesign & hdiutil so the test runs fast without touching disk images.
    cat > "${work}/bin/codesign" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

    cat > "${work}/bin/hdiutil" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == "create" ]]; then
    dmg="${!#}"
    printf 'fake-dmg\n' > "${dmg}"
fi
exit 0
EOF

    chmod +x "${work}/bin/cargo" "${work}/bin/swift" "${work}/bin/lipo" \
             "${work}/bin/codesign" "${work}/bin/hdiutil"
}

assert_has_arch() {
    local file="$1"
    local expected="$2"
    local actual
    actual="$(sed -n 's/^ARCHS=//p' "${file}")"
    if [[ " ${actual} " != *" ${expected} "* ]]; then
        echo "FAIL: ${file} missing arch '${expected}' (actual: '${actual}')" >&2
        return 1
    fi
}

echo "=== Test 1: --arch universal on x86_64 host must bundle arm64 + x86_64 for both binaries ==="
WORK1="${TMP_ROOT}/case1"
setup_fixture "${WORK1}"
FAKE_HOST_ARCH=x86_64 PATH="${WORK1}/bin:${PATH}" \
    "${WORK1}/repo/macos/scripts/package-dmg.sh" \
    --arch universal \
    --version 1.0.0 \
    --output-dir "${WORK1}/out" \
    --dmg-name "test.dmg" >/dev/null

APP1="${WORK1}/repo/macos/dist/Outline Proxy.app"
assert_has_arch "${APP1}/Contents/MacOS/OutlineProxy" "arm64"
assert_has_arch "${APP1}/Contents/MacOS/OutlineProxy" "x86_64"
assert_has_arch "${APP1}/Contents/Resources/outline-client" "arm64"
assert_has_arch "${APP1}/Contents/Resources/outline-client" "x86_64"
echo "PASS: Test 1"

echo "=== Test 2: --arch universal must fail if OutlineProxy is missing arm64 ==="
WORK2="${TMP_ROOT}/case2"
setup_fixture "${WORK2}"
if FAKE_HOST_ARCH=x86_64 FAKE_SWIFT_UNIVERSAL_ARCHS=x86_64 PATH="${WORK2}/bin:${PATH}" \
    "${WORK2}/repo/macos/scripts/package-dmg.sh" \
    --arch universal \
    --version 1.0.0 \
    --output-dir "${WORK2}/out" \
    --dmg-name "test.dmg" >/dev/null 2>&1; then
    echo "FAIL: Test 2 — package-dmg.sh succeeded despite single-arch x86_64 OutlineProxy" >&2
    exit 1
fi
echo "PASS: Test 2"

echo "All macOS package architecture tests passed."
