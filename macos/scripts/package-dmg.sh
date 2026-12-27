#!/usr/bin/env bash
set -euo pipefail

# Скрипт сборки и упаковки DMG-образа Outline Proxy для macOS.
# Поддерживает архитектуры: universal (x86_64 + arm64), aarch64 (Apple Silicon), x86_64 (Intel), native.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MACOS_DIR}/.." && pwd)"
DIST_DIR="${MACOS_DIR}/dist"

ARCH="native"
VERSION=""
OUTPUT_DIR="${DIST_DIR}"
DMG_NAME=""
APP_PATH=""
SKIP_BUILD=false

# Разбор аргументов командной строки
while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            ARCH="$2"
            shift 2
            ;;
        --version)
            VERSION="$2"
            shift 2
            ;;
        --output-dir)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --dmg-name)
            DMG_NAME="$2"
            shift 2
            ;;
        --app-path)
            APP_PATH="$2"
            SKIP_BUILD=true
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=true
            shift
            ;;
        -h|--help)
            echo "Использование: $0 [опции]"
            echo "Опции:"
            echo "  --arch <native|universal|aarch64|x86_64>  Архитектура бинарников (по умолчанию: native)"
            echo "  --version <версия>                      Версия для имени файла (по умолчанию из Cargo.toml)"
            echo "  --output-dir <каталог>                  Куда сохранить DMG (по умолчанию: macos/dist)"
            echo "  --dmg-name <имя>                        Точное имя DMG-файла"
            echo "  --app-path <путь>                       Использовать уже собранный .app"
            echo "  --skip-build                            Пропустить сборку и взять существующий .app"
            exit 0
            ;;
        *)
            echo "Неизвестный параметр: $1" >&2
            exit 1
            ;;
    esac
done

# Определение версии, если не передана явно
if [[ -z "${VERSION}" ]]; then
    if [[ -f "${REPO_ROOT}/Cargo.toml" ]]; then
        VERSION="$(awk '/^\[workspace\.package\]/{f=1;next} /^\[/{f=0} f && /^version *=/{gsub(/.*version *= *"|".*/, ""); print; exit}' "${REPO_ROOT}/Cargo.toml")"
    elif [[ -f "${MACOS_DIR}/Resources/Info.plist" ]]; then
        VERSION="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "${MACOS_DIR}/Resources/Info.plist" 2>/dev/null || echo "1.0.0")"
    else
        VERSION="1.0.0"
    fi
fi

if [[ "${OUTPUT_DIR}" != /* ]]; then
    OUTPUT_DIR="${REPO_ROOT}/${OUTPUT_DIR}"
fi
mkdir -p "${OUTPUT_DIR}"

APP_BUNDLE="${DIST_DIR}/Outline Proxy.app"
if [[ -n "${APP_PATH}" ]]; then
    APP_BUNDLE="${APP_PATH}"
fi

echo "=========================================="
echo "Сборка DMG-образа Outline Proxy v${VERSION}"
echo "Архитектура: ${ARCH}"
echo "=========================================="

if [[ "${SKIP_BUILD}" == "false" ]]; then
    echo "==> [1/4] Сборка приложения OutlineProxy.app (${ARCH})..."
    
    cd "${REPO_ROOT}"
    
    case "${ARCH}" in
        universal)
            echo "--> Сборка Rust-движка (aarch64 + x86_64)..."
            cargo build -p outline-client --release --target aarch64-apple-darwin
            cargo build -p outline-client --release --target x86_64-apple-darwin
            
            mkdir -p "${REPO_ROOT}/target/universal/release"
            lipo -create \
                "${REPO_ROOT}/target/aarch64-apple-darwin/release/outline-client" \
                "${REPO_ROOT}/target/x86_64-apple-darwin/release/outline-client" \
                -output "${REPO_ROOT}/target/universal/release/outline-client"
            RUST_BIN="${REPO_ROOT}/target/universal/release/outline-client"

            echo "--> Сборка Swift GUI (arm64 + x86_64)..."
            cd "${MACOS_DIR}"
            swift build -c release --arch arm64 --arch x86_64
            SWIFT_BIN="$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)/OutlineProxy"
            ;;

        aarch64|arm64)
            echo "--> Сборка Rust-движка (aarch64-apple-darwin)..."
            cargo build -p outline-client --release --target aarch64-apple-darwin
            RUST_BIN="${REPO_ROOT}/target/aarch64-apple-darwin/release/outline-client"

            echo "--> Сборка Swift GUI (arm64)..."
            cd "${MACOS_DIR}"
            swift build -c release --arch arm64
            SWIFT_BIN="$(swift build -c release --arch arm64 --show-bin-path)/OutlineProxy"
            ;;

        x86_64)
            echo "--> Сборка Rust-движка (x86_64-apple-darwin)..."
            cargo build -p outline-client --release --target x86_64-apple-darwin
            RUST_BIN="${REPO_ROOT}/target/x86_64-apple-darwin/release/outline-client"

            echo "--> Сборка Swift GUI (x86_64)..."
            cd "${MACOS_DIR}"
            swift build -c release --arch x86_64
            SWIFT_BIN="$(swift build -c release --arch x86_64 --show-bin-path)/OutlineProxy"
            ;;

        native|*)
            echo "--> Нативная сборка Rust-движка под хост..."
            cargo build -p outline-client --release
            RUST_BIN="${REPO_ROOT}/target/release/outline-client"

            echo "--> Нативная сборка Swift GUI под хост..."
            cd "${MACOS_DIR}"
            swift build -c release
            SWIFT_BIN="$(swift build -c release --show-bin-path)/OutlineProxy"
            ;;
    esac

    # Проверка наличия бинарников
    if [[ ! -f "${SWIFT_BIN:-}" ]]; then
        echo "Ошибка: не найден бинарник Swift: ${SWIFT_BIN:-<пусто>}" >&2
        exit 1
    fi
    if [[ ! -f "${RUST_BIN:-}" ]]; then
        echo "Ошибка: не найден бинарник Rust: ${RUST_BIN:-<пусто>}" >&2
        exit 1
    fi

    # Проверка архитектур собранных бинарников (исключает тихую деградацию до одной архитектуры)
    verify_binary_archs() {
        local bin_path="$1"
        shift
        local actual_archs
        actual_archs="$(lipo -archs "${bin_path}")"
        for req_arch in "$@"; do
            if [[ " ${actual_archs} " != *" ${req_arch} "* ]]; then
                echo "Ошибка: бинарник ${bin_path} не содержит архитектуру ${req_arch} (фактически: ${actual_archs})" >&2
                exit 1
            fi
        done
    }

    case "${ARCH}" in
        universal)
            verify_binary_archs "${SWIFT_BIN}" arm64 x86_64
            verify_binary_archs "${RUST_BIN}" arm64 x86_64
            ;;
        aarch64|arm64)
            verify_binary_archs "${SWIFT_BIN}" arm64
            verify_binary_archs "${RUST_BIN}" arm64
            ;;
        x86_64)
            verify_binary_archs "${SWIFT_BIN}" x86_64
            verify_binary_archs "${RUST_BIN}" x86_64
            ;;
    esac

    # Сборка структуры бандла
    echo "==> [2/4] Формирование бандла ${APP_BUNDLE}..."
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

    cp "${MACOS_DIR}/Resources/"*.png "${APP_BUNDLE}/Contents/Resources/" 2>/dev/null || true
    cp "${MACOS_DIR}/Resources/"*.icns "${APP_BUNDLE}/Contents/Resources/"

    chmod +x "${APP_BUNDLE}/Contents/MacOS/OutlineProxy"
    chmod +x "${APP_BUNDLE}/Contents/Resources/outline-client"
    chmod +x "${APP_BUNDLE}/Contents/Resources/tun-runner.sh"

    # Ad-hoc подпись бандла
    codesign --force --deep --sign - "${APP_BUNDLE}"
fi

if [[ ! -d "${APP_BUNDLE}" ]]; then
    echo "Ошибка: бандл приложения не найден по пути: ${APP_BUNDLE}" >&2
    exit 1
fi

# Имя выходного DMG файла
if [[ -z "${DMG_NAME}" ]]; then
    if [[ "${ARCH}" == "universal" ]]; then
        DMG_NAME="OutlineProxy-v${VERSION}-macOS-Universal.dmg"
    elif [[ "${ARCH}" == "native" ]]; then
        DMG_NAME="OutlineProxy-v${VERSION}-macOS.dmg"
    else
        DMG_NAME="OutlineProxy-v${VERSION}-macOS-${ARCH}.dmg"
    fi
fi

DMG_PATH="${OUTPUT_DIR}/${DMG_NAME}"
TEMP_DMG="${OUTPUT_DIR}/pack.temp.dmg"

echo "==> [3/4] Подготовка содержимого образа DMG..."
STAGING_DIR="$(mktemp -d -t outline-dmg-staging-XXXXXX)"
cleanup() {
    rm -rf "${STAGING_DIR}" "${TEMP_DMG}" 2>/dev/null || true
}
trap cleanup EXIT

# Копируем приложение и ярлык /Applications для Drag-and-Drop установки
cp -R "${APP_BUNDLE}" "${STAGING_DIR}/Outline Proxy.app"
ln -s /Applications "${STAGING_DIR}/Applications"

# Use the icon from the packaged app, including when --app-path supplies it.
BUNDLE_ICON_NAME="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIconFile' "${APP_BUNDLE}/Contents/Info.plist" 2>/dev/null || true)"
VOLUME_ICON="${APP_BUNDLE}/Contents/Resources/${BUNDLE_ICON_NAME%.icns}.icns"
if [[ ! -f "${VOLUME_ICON}" ]]; then
    VOLUME_ICON="${MACOS_DIR}/Resources/AppIcon.icns"
fi
if [[ -f "${VOLUME_ICON}" ]]; then
    cp "${VOLUME_ICON}" "${STAGING_DIR}/.VolumeIcon.icns"
    if command -v SetFile >/dev/null 2>&1; then
        SetFile -a C "${STAGING_DIR}" 2>/dev/null || true
    fi
fi

echo "==> [4/4] Создание сжатого DMG-образа: ${DMG_PATH}..."
rm -f "${DMG_PATH}" "${TEMP_DMG}"

hdiutil create \
    -volname "Outline Proxy" \
    -srcfolder "${STAGING_DIR}" \
    -ov \
    -format UDZO \
    "${DMG_PATH}"

# Проверка целостности созданного DMG
hdiutil verify "${DMG_PATH}" >/dev/null

# Вычисление контрольной суммы SHA256
SHA_FILE="${DMG_PATH}.sha256"
if command -v shasum >/dev/null 2>&1; then
    (cd "${OUTPUT_DIR}" && shasum -a 256 "$(basename "${DMG_PATH}")" > "$(basename "${SHA_FILE}")")
elif command -v sha256sum >/dev/null 2>&1; then
    (cd "${OUTPUT_DIR}" && sha256sum "$(basename "${DMG_PATH}")" > "$(basename "${SHA_FILE}")")
fi

DMG_SIZE="$(du -h "${DMG_PATH}" | awk '{print $1}')"

echo ""
echo "=========================================="
echo "✅ DMG-образ успешно создан!"
echo "Файл:    ${DMG_PATH}"
echo "Размер:  ${DMG_SIZE}"
if [[ -f "${SHA_FILE}" ]]; then
    echo "SHA256:  $(cat "${SHA_FILE}")"
fi
echo "=========================================="
