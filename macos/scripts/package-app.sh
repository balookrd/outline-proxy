#!/usr/bin/env bash
set -euo pipefail

# Scripts directory and repo root
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MACOS_DIR}/.." && pwd)"
DIST_DIR="${MACOS_DIR}/dist"
APP_BUNDLE="${DIST_DIR}/Outline Proxy.app"

CREATE_DMG=false
for arg in "$@"; do
    case "$arg" in
        --dmg)
            CREATE_DMG=true
            ;;
        -h|--help)
            echo "Использование: $0 [--dmg]"
            echo "  --dmg    Собрать приложение и упаковать в DMG-образ"
            exit 0
            ;;
    esac
done

echo "=== Сборка Outline Proxy для macOS ==="

# 1. Сборка Rust-ядра
echo "==> [1/4] Компиляция outline-client (release)..."
cd "${REPO_ROOT}"
cargo build -p outline-client --release

# 2. Сборка Swift приложения
echo "==> [2/4] Компиляция Swift-приложения (release)..."
cd "${MACOS_DIR}"
swift build -c release

# Определение путей к собранным бинарникам
SWIFT_BIN="$(swift build -c release --show-bin-path)/OutlineProxy"
RUST_BIN="${REPO_ROOT}/target/release/outline-client"

if [[ ! -f "${SWIFT_BIN}" ]]; then
    echo "Ошибка: не найден бинарник Swift: ${SWIFT_BIN}" >&2
    exit 1
fi

if [[ ! -f "${RUST_BIN}" ]]; then
    echo "Ошибка: не найден бинарник Rust: ${RUST_BIN}" >&2
    exit 1
fi

# 3. Формирование бандла .app
echo "==> [3/4] Сборка бандла ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS"
mkdir -p "${APP_BUNDLE}/Contents/Resources"

cp "${MACOS_DIR}/Resources/Info.plist" "${APP_BUNDLE}/Contents/Info.plist"
echo -n "APPL????" > "${APP_BUNDLE}/Contents/PkgInfo"

# Внедрение динамических метаданных сборки в Info.plist
PLIST="${APP_BUNDLE}/Contents/Info.plist"
GIT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo "")"
GIT_DIRTY=""
if ! git -C "${REPO_ROOT}" diff --quiet 2>/dev/null; then
    GIT_DIRTY="-dirty"
fi
COMMIT_STR="${GIT_COMMIT}${GIT_DIRTY}"

CURRENT_TAG="$(git -C "${REPO_ROOT}" describe --tags --exact-match 2>/dev/null || echo "")"
if [[ "${CURRENT_TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    BUILD_CHANNEL="release"
    APP_VERSION="${CURRENT_TAG#v}"
else
    BUILD_CHANNEL="nightly"
    APP_VERSION="${VERSION:-$(awk '/^\[workspace\.package\]/{f=1;next} /^\[/{f=0} f && /^version *=/{gsub(/.*version *= *"|".*/, ""); print; exit}' "${REPO_ROOT}/Cargo.toml")}"
fi

BUILD_DATE="$(date -u +'%Y-%m-%d')"

/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${APP_VERSION}" "${PLIST}" 2>/dev/null || \
/usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string ${APP_VERSION}" "${PLIST}"

/usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${COMMIT_STR:-1}" "${PLIST}" 2>/dev/null || \
/usr/libexec/PlistBuddy -c "Add :CFBundleVersion string ${COMMIT_STR:-1}" "${PLIST}"

/usr/libexec/PlistBuddy -c "Set :OutlineBuildCommit ${COMMIT_STR}" "${PLIST}" 2>/dev/null || \
/usr/libexec/PlistBuddy -c "Add :OutlineBuildCommit string ${COMMIT_STR}" "${PLIST}"

/usr/libexec/PlistBuddy -c "Set :OutlineBuildChannel ${BUILD_CHANNEL}" "${PLIST}" 2>/dev/null || \
/usr/libexec/PlistBuddy -c "Add :OutlineBuildChannel string ${BUILD_CHANNEL}" "${PLIST}"

/usr/libexec/PlistBuddy -c "Set :OutlineBuildDate ${BUILD_DATE}" "${PLIST}" 2>/dev/null || \
/usr/libexec/PlistBuddy -c "Add :OutlineBuildDate string ${BUILD_DATE}" "${PLIST}"

cp "${SWIFT_BIN}" "${APP_BUNDLE}/Contents/MacOS/OutlineProxy"
cp "${RUST_BIN}" "${APP_BUNDLE}/Contents/Resources/outline-client"
cp "${MACOS_DIR}/Resources/tun-runner.sh" "${APP_BUNDLE}/Contents/Resources/tun-runner.sh"

# Скопировать иконки и графические ассеты интерфейса (логотипы, кольцо, карта мира)
cp "${MACOS_DIR}/Resources/"*.png "${APP_BUNDLE}/Contents/Resources/" 2>/dev/null || true
if [[ -f "${MACOS_DIR}/Resources/AppIcon.icns" ]]; then
    cp "${MACOS_DIR}/Resources/AppIcon.icns" "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"
fi

chmod +x "${APP_BUNDLE}/Contents/MacOS/OutlineProxy"
chmod +x "${APP_BUNDLE}/Contents/Resources/outline-client"
chmod +x "${APP_BUNDLE}/Contents/Resources/tun-runner.sh"

# 4. Ad-hoc подпись (работает на любом Mac без платного Developer ID)
echo "==> [4/4] Ad-hoc подпись бандла..."
codesign --force --deep --sign - "${APP_BUNDLE}"

echo ""
echo "✅ Приложение успешно собрано: ${APP_BUNDLE}"
echo "Для запуска выполните: open \"${APP_BUNDLE}\""

if [[ "${CREATE_DMG}" == "true" ]]; then
    echo ""
    "${SCRIPT_DIR}/package-dmg.sh" --skip-build
fi
