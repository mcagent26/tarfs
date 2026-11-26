#!/usr/bin/env bash
set -euo pipefail

# Build script for TarFS macOS App Extensions (.appex)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${PACKAGE_DIR}/.build"
OUTPUT_DIR="${PACKAGE_DIR}/Products"

mkdir -p "${OUTPUT_DIR}"

echo "Building Swift Package..."
cd "${PACKAGE_DIR}"
BIN_DIR="${BUILD_DIR}/release"
HOST_BIN_DIR="${BUILD_DIR}/appex-host"
HOST_BIN="${HOST_BIN_DIR}/TarFSExtensionHost"
mkdir -p /tmp/clang-cache

if ! swift build -c release --product TarFSMacExtension 2>/dev/null; then
    echo "Using direct swiftc fallback build with module cache..."
    mkdir -p "${BIN_DIR}"
    swiftc -module-cache-path /tmp/clang-cache -O -emit-module -emit-library -module-name TarFSMacExtension Sources/TarFSMacExtension/*.swift -o "${BIN_DIR}/libTarFSMacExtension.dylib"
fi

echo "Building app extension host binary (_NSExtensionMain)..."
mkdir -p "${HOST_BIN_DIR}"
swiftc -module-cache-path /tmp/clang-cache -O -parse-as-library -application-extension -module-name TarFSMacExtension -Xlinker -e -Xlinker _NSExtensionMain Sources/TarFSMacExtension/*.swift -o "${HOST_BIN}"

echo "Building TarFSApp macOS Desktop UI..."
if ! swift build -c release --product TarFSApp 2>/dev/null; then
    echo "Using direct swiftc build for TarFSApp..."
    mkdir -p "${BIN_DIR}"
    swiftc -module-cache-path /tmp/clang-cache -O -parse-as-library Sources/TarFSAppCore/*.swift Sources/TarFSApp/*.swift -o "${BIN_DIR}/TarFSApp"
fi

function package_appex() {
    local ext_name="$1"
    local info_plist="$2"
    local appex_dir="${OUTPUT_DIR}/${ext_name}.appex"
    local contents_dir="${appex_dir}/Contents"
    local macos_dir="${contents_dir}/MacOS"

    echo "Packaging ${ext_name}.appex..."
    rm -rf "${appex_dir}"
    mkdir -p "${macos_dir}"

    cp "${PACKAGE_DIR}/Config/${info_plist}" "${contents_dir}/Info.plist"
    
    # Copy compiled app-extension executable (_NSExtensionMain)
    if [ -f "${HOST_BIN}" ]; then
        cp "${HOST_BIN}" "${macos_dir}/${ext_name}"
        chmod +x "${macos_dir}/${ext_name}"
    elif [ -f "${BIN_DIR}/TarFSMacExtension" ]; then
        cp "${BIN_DIR}/TarFSMacExtension" "${macos_dir}/${ext_name}"
        chmod +x "${macos_dir}/${ext_name}"
    else
        echo "Error: missing compiled extension host binary at ${HOST_BIN}" >&2
        exit 1
    fi

    # Ad-hoc codesign if codesign tool is present
    if command -v codesign >/dev/null 2>&1; then
        echo "Ad-hoc signing ${ext_name}.appex..."
        local ent_file="${PACKAGE_DIR}/Config/TarFSExtension.entitlements"
        if [ "${ext_name}" = "TarFSKit" ]; then
            ent_file="${PACKAGE_DIR}/Config/TarFSKit.entitlements"
        fi
        codesign --force --deep --sign - --entitlements "${ent_file}" "${appex_dir}" || true
    fi

    echo "Created ${appex_dir}"
}

package_appex "TarFSFinderSync" "Info-FinderSync.plist"
package_appex "TarFSKit" "Info-FSKit.plist"
package_appex "TarFSFileProvider" "Info-FileProvider.plist"

APP_BUNDLE="${OUTPUT_DIR}/TarFS.app"
APP_CONTENTS="${APP_BUNDLE}/Contents"
APP_MACOS="${APP_CONTENTS}/MacOS"
APP_RESOURCES="${APP_CONTENTS}/Resources"
APP_PLUGINS="${APP_CONTENTS}/PlugIns"

echo "Packaging TarFS.app..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_MACOS}" "${APP_RESOURCES}" "${APP_PLUGINS}"

cat > "${APP_CONTENTS}/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>TarFSApp</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.tarfs.desktop</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>TarFS</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

if [ -f "${BIN_DIR}/TarFSApp" ]; then
    cp "${BIN_DIR}/TarFSApp" "${APP_MACOS}/TarFSApp"
fi

if [ -f "${PACKAGE_DIR}/Config/AppIcon.icns" ]; then
    cp "${PACKAGE_DIR}/Config/AppIcon.icns" "${APP_RESOURCES}/AppIcon.icns"
fi

for ext in TarFSFinderSync.appex TarFSKit.appex TarFSFileProvider.appex; do
    if [ -d "${OUTPUT_DIR}/${ext}" ]; then
        cp -R "${OUTPUT_DIR}/${ext}" "${APP_PLUGINS}/${ext}"
    fi
done

if command -v codesign >/dev/null 2>&1; then
    echo "Ad-hoc signing TarFS.app..."
    codesign --force --deep --sign - "${APP_BUNDLE}" || true
fi

echo "Created ${APP_BUNDLE}"
echo "TarFS macOS App Extension packaging complete!"
