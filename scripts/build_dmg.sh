#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
APP="${CNWOW_DMG_APP:-$BUILD/CN-WoW Patcher.app}"
HDIUTIL="${CNWOW_HDIUTIL:-hdiutil}"

if [ ! -d "$APP" ]; then
    echo "error: $APP not found; run ./scripts/build_app.sh first" >&2
    exit 1
fi

# A caller may supply an existing, correctly signed app from a different build.
check_notices() {
    local resources="$1/Contents/Resources" source_name name
    for name in LICENSE.txt THIRD_PARTY_NOTICES.txt; do
        source_name="$name"
        if [ "$name" = LICENSE.txt ]; then source_name=LICENSE; fi
        if [ ! -f "$ROOT/$source_name" ] || [ ! -s "$ROOT/$source_name" ] ||
           [ -L "$resources/$name" ] || [ ! -f "$resources/$name" ] ||
           ! cmp -s "$ROOT/$source_name" "$resources/$name"; then
            echo "error: missing or mismatched bundled $name; rebuild the app" >&2
            exit 1
        fi
    done
}

check_notices "$APP"
codesign --verify --deep --strict "$APP"

APP_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")"
APP_BUILD="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$APP/Contents/Info.plist" 2>/dev/null || true)"
if [ -z "$APP_VER" ]; then
    echo "error: failed to read CFBundleShortVersionString from $APP" >&2
    exit 1
fi

case "$APP_VER" in
    *-*)
        if [ -n "$APP_BUILD" ]; then
            DEFAULT_DMG="$BUILD/CN-WoW-Patcher-Mac-${APP_VER}-b${APP_BUILD}-arm64.dmg"
        else
            DEFAULT_DMG="$BUILD/CN-WoW-Patcher-Mac-${APP_VER}-arm64.dmg"
        fi
        ;;
    *)
        DEFAULT_DMG="$BUILD/CN-WoW-Patcher-Mac-${APP_VER}-arm64.dmg"
        ;;
esac
OUT_DMG="${1:-$DEFAULT_DMG}"
OUT_DIR="$(dirname "$OUT_DMG")"
mkdir -p "$OUT_DIR"

# R30 (C40): Create & verify in a same-filesystem temp file so failures never clobber an existing DMG!
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/cnwow-dmg-stage.XXXXXX")"
TMP_DMG="${OUT_DIR}/.$(basename "$OUT_DMG").tmp.$$.dmg"
trap 'rm -rf "$STAGE" "$TMP_DMG"' EXIT

echo "[1/3] Staging CN-WoW Patcher ${APP_VER} for DMG..."
ditto "$APP" "$STAGE/CN-WoW Patcher.app"
xattr -cr "$STAGE/CN-WoW Patcher.app" 2>/dev/null || true
check_notices "$STAGE/CN-WoW Patcher.app"
ln -s /Applications "$STAGE/Applications"

cat > "$STAGE/安装说明.txt" << EOF
CN-WoW Patcher for macOS (${APP_VER}) 安装说明
==================================================

适用于搭载 Apple Silicon（M 系列芯片）的 Mac，需要 macOS 14.0 或更高版本。

一、首次安装
   请先阅读项目首页的「快速上手」，按第 1 步至第 3 步依次操作。
   https://github.com/vecelli12/CN_WoW_Uncensor_Patch_macOS#readme

   安装时，把「CN-WoW Patcher.app」拖到「Applications（应用程序）」文件夹。
   如提示「已损坏」或「无法验证开发者」，请按教程第 2 步的完整说明处理。
   打开 APP 后，在 APP 主界面点击「安装后台服务」。

二、从旧版升级
   将新版拖到「应用程序」文件夹，选择「替换」。
   打开 APP，在 APP 主界面按提示点击「更新后台服务」。
   如果出现「需重启」，请完全退出对应的游戏窗口，再从战网进入。
   只需重启游戏，不用重启电脑。
   如提示「已损坏」或「无法验证开发者」，请看首页教程第 2 步。若外置盘权限受限，请看首页「外接硬盘 / 移动 SSD」说明。

三、查看许可证和来源说明
   在「应用程序」中右键点击「CN-WoW Patcher」，选择「显示包内容」，
   依次打开 Contents 和 Resources，查看 LICENSE.txt 和 THIRD_PARTY_NOTICES.txt。
EOF

echo "[2/3] Creating compressed UDZO disk image..."
rm -f "$TMP_DMG"
"$HDIUTIL" create \
    -volname "CN-WoW Patcher ${APP_VER}" \
    -srcfolder "$STAGE" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "$TMP_DMG" >/dev/null

echo "[3/3] Verifying DMG checksum & atomic replace..."
"$HDIUTIL" verify "$TMP_DMG" >/dev/null
mv -f "$TMP_DMG" "$OUT_DMG"

DMG_SHA256="$(shasum -a 256 "$OUT_DMG" | awk '{print $1}')"
DMG_SIZE="$(du -h "$OUT_DMG" | awk '{print $1}')"

echo "  [OK] verified DMG: $OUT_DMG (${DMG_SIZE}, ver=${APP_VER}, build=${APP_BUILD:-none})"
echo "  [OK] sha256=${DMG_SHA256}"
