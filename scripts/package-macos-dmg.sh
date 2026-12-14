#!/usr/bin/env bash
set -euo pipefail

# Packages TarFS (CLI, daemon, and macOS App Extensions) into a distributable .dmg disk image.
# Usage:
#   ./scripts/package-macos-dmg.sh [--version 0.1.0] [--sign "<Developer ID Identity>"] [--output dist/TarFS-0.1.0.dmg] [--skip-build] [--debug]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VERSION="0.1.0"
GIT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo "unknown")"
GIT_DATE="$(git -C "${REPO_ROOT}" show -s --format=%cs HEAD 2>/dev/null || echo "unknown")"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"
SKIP_BUILD=0
BUILD_PROFILE="release"
OUTPUT_DMG=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="$2"
            shift 2
            ;;
        --sign)
            CODESIGN_IDENTITY="$2"
            shift 2
            ;;
        --output)
            OUTPUT_DMG="$2"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --debug)
            BUILD_PROFILE="debug"
            shift
            ;;
        -h|--help)
            sed -n '3,6p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "Error: macOS .dmg packaging must be run on macOS (Darwin)." >&2
    exit 1
fi

if [[ -z "${OUTPUT_DMG}" ]]; then
    if [[ "${BUILD_PROFILE}" == "debug" ]]; then
        OUTPUT_DMG="${REPO_ROOT}/dist/TarFS-${VERSION}-debug.dmg"
    else
        OUTPUT_DMG="${REPO_ROOT}/dist/TarFS-${VERSION}.dmg"
    fi
fi

DIST_DIR="${REPO_ROOT}/dist"
STAGING_DIR="${DIST_DIR}/dmg-staging"
APP_DIR="${STAGING_DIR}/TarFS.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
EXTENSIONS_DIR="${CONTENTS_DIR}/Extensions"
PLUGINS_DIR="${CONTENTS_DIR}/PlugIns"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

cd "${REPO_ROOT}"

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    if [[ "${BUILD_PROFILE}" == "debug" ]]; then
        echo "==> Building Rust debug binaries (tarfs, tarfsd)..."
        cargo build -p tarfs-cli -p tarfsd

        echo "==> Building macOS App Extensions (.appex) & debug TarFSApp..."
        "${REPO_ROOT}/macos-fskit-ext/Scripts/build-appex.sh"
        swift build --package-path "${REPO_ROOT}/macos-fskit-ext" -c debug --product TarFSApp
    else
        echo "==> Building Rust release binaries (tarfs, tarfsd)..."
        cargo build --release -p tarfs-cli -p tarfsd

        echo "==> Building macOS App Extensions (.appex)..."
        "${REPO_ROOT}/macos-fskit-ext/Scripts/build-appex.sh"
    fi
fi

for bin in tarfs tarfsd; do
    if [[ ! -x "${REPO_ROOT}/target/${BUILD_PROFILE}/${bin}" ]]; then
        echo "Error: missing ${BUILD_PROFILE} binary target/${BUILD_PROFILE}/${bin}. Run without --skip-build." >&2
        exit 1
    fi
done

echo "==> Assembling TarFS.app bundle (${BUILD_PROFILE})..."
rm -rf "${STAGING_DIR}"
mkdir -p "${MACOS_DIR}" "${EXTENSIONS_DIR}" "${PLUGINS_DIR}" "${RESOURCES_DIR}"

cp "${REPO_ROOT}/target/${BUILD_PROFILE}/tarfs"  "${MACOS_DIR}/tarfs"
cp "${REPO_ROOT}/target/${BUILD_PROFILE}/tarfsd" "${MACOS_DIR}/tarfsd"
chmod +x "${MACOS_DIR}/tarfs" "${MACOS_DIR}/tarfsd"

APP_BIN="${REPO_ROOT}/macos-fskit-ext/.build/${BUILD_PROFILE}/TarFSApp"
if [[ ! -x "${APP_BIN}" ]]; then
    echo "Error: missing compiled TarFSApp binary at ${APP_BIN}. Run without --skip-build." >&2
    exit 1
fi
cp "${APP_BIN}" "${MACOS_DIR}/TarFSApp"
chmod +x "${MACOS_DIR}/TarFSApp"

cat > "${CONTENTS_DIR}/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>TarFS</string>
    <key>CFBundleExecutable</key>
    <string>TarFSApp</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.tarfs.macos</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>TarFS</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>TarFSGitCommit</key>
    <string>${GIT_COMMIT}</string>
    <key>TarFSGitDate</key>
    <string>${GIT_DATE}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLName</key>
            <string>com.tarfs.app.oauth</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>com.tarfs.app</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
PLIST

# Copy app icon if present
if [[ -f "${REPO_ROOT}/macos-fskit-ext/Config/AppIcon.icns" ]]; then
    cp "${REPO_ROOT}/macos-fskit-ext/Config/AppIcon.icns" "${RESOURCES_DIR}/AppIcon.icns"
fi

# Embed ExtensionKit and PlugInKit bundles if built
PRODUCTS_DIR="${REPO_ROOT}/macos-fskit-ext/Products"
if [[ -d "${PRODUCTS_DIR}/TarFSKit.appex" ]]; then
    cp -R "${PRODUCTS_DIR}/TarFSKit.appex" "${EXTENSIONS_DIR}/"
fi
if [[ -d "${PRODUCTS_DIR}/TarFSFileProvider.appex" ]]; then
    cp -R "${PRODUCTS_DIR}/TarFSFileProvider.appex" "${PLUGINS_DIR}/"
fi
if [[ -d "${PRODUCTS_DIR}/TarFSFinderSync.appex" ]]; then
    cp -R "${PRODUCTS_DIR}/TarFSFinderSync.appex" "${PLUGINS_DIR}/"
fi

echo "==> Signing TarFS.app (identity: ${CODESIGN_IDENTITY})..."
ENTITLEMENTS="${REPO_ROOT}/macos-fskit-ext/Config/TarFSExtension.entitlements"
SIGN_ARGS=(--force --sign "${CODESIGN_IDENTITY}")
if [[ "${CODESIGN_IDENTITY}" != "-" ]]; then
    SIGN_ARGS+=(--options runtime --timestamp)
fi

# Sign nested extensions first (inside-out) and validate Mach-O executable + CFBundleExecutable
for appex in "${EXTENSIONS_DIR}"/*.appex "${PLUGINS_DIR}"/*.appex; do
    if [[ -d "${appex}" ]]; then
        exec_name=$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "${appex}/Contents/Info.plist")
        exec_path="${appex}/Contents/MacOS/${exec_name}"
        if [[ ! -x "${exec_path}" ]]; then
            echo "Error: missing executable '${exec_path}' declared by CFBundleExecutable in ${appex}/Contents/Info.plist" >&2
            exit 1
        fi
        if ! file "${exec_path}" | grep -q "Mach-O 64-bit executable"; then
            echo "Error: extension binary '${exec_path}' is not a Mach-O 64-bit executable (got: $(file "${exec_path}"))" >&2
            exit 1
        fi
        appex_ent="${ENTITLEMENTS}"
        if [[ "$(basename "${appex}")" == "TarFSKit.appex" ]]; then
            appex_ent="${REPO_ROOT}/macos-fskit-ext/Config/TarFSKit.entitlements"
        fi
        codesign "${SIGN_ARGS[@]}" --entitlements "${appex_ent}" "${appex}"
    fi
done

codesign "${SIGN_ARGS[@]}" "${MACOS_DIR}/tarfs"
codesign "${SIGN_ARGS[@]}" "${MACOS_DIR}/tarfsd"
codesign "${SIGN_ARGS[@]}" "${APP_DIR}"

# Standard macOS drag-and-drop Applications symlink inside DMG
ln -s /Applications "${STAGING_DIR}/Applications"

mkdir -p "$(dirname "${OUTPUT_DMG}")"
rm -f "${OUTPUT_DMG}"

echo "==> Creating DMG at ${OUTPUT_DMG}..."
hdiutil create \
    -volname "TarFS ${VERSION}" \
    -srcfolder "${STAGING_DIR}" \
    -ov \
    -format UDZO \
    "${OUTPUT_DMG}"

rm -rf "${STAGING_DIR}"

echo "==> Done!"
ls -lh "${OUTPUT_DMG}"
shasum -a 256 "${OUTPUT_DMG}"
