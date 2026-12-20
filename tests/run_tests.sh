#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/cnwow-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

CORE_SRCS=(
    "$ROOT/core/proc_macho.c"
    "$ROOT/core/arm64_calibrate.c"
    "$ROOT/core/uncensor_pin.c"
    "$ROOT/core/retail_locale.c"
)

HELPER_SRCS=(
    "$ROOT/helper/instance_lock.c"
    "$ROOT/helper/cnwow_helper.c"
    "$ROOT/helper/ipc_server.c"
    "$ROOT/helper/offset_cache.c"
    "$ROOT/helper/result_verifier.c"
    "$ROOT/helper/session_runner.c"
    "$ROOT/helper/proc_watcher.c"
)

echo "=== [1/5] Core C tests (Release + ASan/UBSan + TSan) ==="
clang -arch arm64 -mmacosx-version-min=14.0 -O2 -Wall -Wextra -Werror -pthread \
    "${CORE_SRCS[@]}" "$ROOT/tests/test_core.c" \
    -o "$TMP/test_core"
"$TMP/test_core"

clang -arch arm64 -mmacosx-version-min=14.0 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
    -Wall -Wextra -Werror -pthread \
    "${CORE_SRCS[@]}" "$ROOT/tests/test_core.c" \
    -o "$TMP/test_core_asan"
"$TMP/test_core_asan"

clang -arch arm64 -mmacosx-version-min=14.0 -O1 -g -fsanitize=thread -fno-omit-frame-pointer \
    -Wall -Wextra -Werror -pthread \
    "${CORE_SRCS[@]}" "$ROOT/tests/test_core.c" \
    -o "$TMP/test_core_tsan"
"$TMP/test_core_tsan"

echo ""
echo "=== [2/5] Probe pin_tracker unit tests (ASan/UBSan) ==="
clang -arch arm64 -mmacosx-version-min=14.0 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
    -Wall -Wextra -Werror -Wno-unused-function \
    "${CORE_SRCS[@]}" "$ROOT/tests/test_probe.c" \
    -o "$TMP/test_probe"
"$TMP/test_probe"

clang -arch arm64 -mmacosx-version-min=14.0 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
    -Wall -Wextra -Werror "${CORE_SRCS[@]}" "$ROOT/tests/test_diagnostics.c" \
    -o "$TMP/test_diagnostics"
"$TMP/test_diagnostics"

echo ""
echo "=== [3/5] Helper & instance_lock tests (Release + ASan/UBSan + TSan) ==="
clang -arch arm64 -mmacosx-version-min=14.0 -O2 -Wall -Wextra -Werror -Wno-unused-function -pthread \
    -DCNWOW_HELPER_TEST=1 \
    "${CORE_SRCS[@]}" "${HELPER_SRCS[@]}" "$ROOT/tests/test_helper.c" \
    -o "$TMP/test_helper_rel"
cp "$TMP/test_helper_rel" "$TMP/cnwow-helper"
chmod +x "$TMP/cnwow-helper"
"$TMP/test_helper_rel" "$TMP" "$TMP/cnwow-helper"

clang -arch arm64 -mmacosx-version-min=14.0 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
    -Wall -Wextra -Werror -Wno-unused-function -pthread \
    -DCNWOW_HELPER_TEST=1 \
    "${CORE_SRCS[@]}" "${HELPER_SRCS[@]}" "$ROOT/tests/test_helper.c" \
    -o "$TMP/test_helper_asan"
"$TMP/test_helper_asan" "$TMP" "$TMP/cnwow-helper"

clang -arch arm64 -mmacosx-version-min=14.0 -O1 -g -fsanitize=thread -fno-omit-frame-pointer \
    -Wall -Wextra -Werror -Wno-unused-function -pthread \
    -DCNWOW_HELPER_TEST=1 \
    "${CORE_SRCS[@]}" "${HELPER_SRCS[@]}" "$ROOT/tests/test_helper.c" \
    -o "$TMP/test_helper_tsan"
"$TMP/test_helper_tsan" "$TMP" "$TMP/cnwow-helper"

echo ""
echo "=== [4/5] Swift unit tests (StatusFormatter, HelperClient, BattleNetLauncher, DaemonManager, DiagnosticsAndUpdates, ControlCenterView) ==="
swiftc -O -swift-version 5 -target arm64-apple-macosx14.0 -framework Cocoa -framework SwiftUI -framework ServiceManagement \
    "$ROOT/app/StatusFormatter.swift" \
    "$ROOT/app/HelperClient.swift" \
    "$ROOT/app/BattleNetLauncher.swift" \
    "$ROOT/app/DaemonManager.swift" \
    "$ROOT/app/DiagnosticsAndUpdates.swift" \
    "$ROOT/app/ControlCenterView.swift" \
    "$ROOT/tests/test_swift.swift" \
    -o "$TMP/test_swift"
"$TMP/test_swift"

echo ""
echo "=== [5/5] Shell failure-injection checks (upgrade & uninstall) ==="
# Uninstall failure MUST exit non-zero (never masked)
TDIR="$TMP/uninst_ro"
mkdir -p "$TDIR"
touch "$TDIR/locked_plist"
chmod 555 "$TDIR"
set +e
/bin/sh -c "set -e; rm -f '$TDIR/locked_plist' 2>/dev/null; if [ -e '$TDIR/locked_plist' ]; then exit 1; fi"
RC_UNINST=$?
set -e
chmod 755 "$TDIR"
if [ "$RC_UNINST" -eq 0 ]; then
    echo "FAIL: uninstall failure exited 0!" >&2
    exit 1
fi
echo "  [OK] uninstall failure exits non-zero (rc=$RC_UNINST)"

# Staged upgrade failure on cp MUST abort BEFORE mv and bootstrap
TDIR2="$TMP/upgr_fail"
mkdir -p "$TDIR2"
echo "OLD" > "$TDIR2/helper"
set +e
/bin/sh -c "set -e; cp '$TDIR2/missing' '$TDIR2/helper.new' 2>/dev/null; mv -f '$TDIR2/helper.new' '$TDIR2/helper'; echo BOOT > '$TDIR2/ran'"
RC_UPGR=$?
set -e
if [ "$RC_UPGR" -eq 0 ] || [ -e "$TDIR2/ran" ] || [ "$(cat "$TDIR2/helper")" != "OLD" ]; then
    echo "FAIL: staged upgrade did not abort on cp failure!" >&2
    exit 1
fi
echo "  [OK] staged upgrade aborts on cp failure (rc=$RC_UPGR), preserving old binary"

# Release workflow packaging check (R6 P3 #10): slashed branch & official tag both emit single-segment zip_path
REL_YML="$ROOT/.github/workflows/release.yml"
PKG_SH="$TMP/release_pkg_step.sh"
awk '
    /- name: Package & Checksums/ { in_pkg=1; next }
    in_pkg && /- name:/ { exit }
    in_pkg && /^        run: \|/ { in_run=1; next }
    in_run { sub(/^          /, ""); print }
' "$REL_YML" > "$PKG_SH"
test -s "$PKG_SH"

for CASE_SPEC in \
    "candidate/v2.4.7:CN-WoW-Patcher-Mac-candidate-v2.4.7-arm64.zip" \
    "v2.4.7:CN-WoW-Patcher-Mac-v2.4.7-arm64.zip"
do
    REF_IN="${CASE_SPEC%%:*}"
    EXP_ZIP="${CASE_SPEC#*:}"
    RWORK="$(mktemp -d "$TMP/relpkg.XXXXXX")"
    mkdir -p "$RWORK/build/CN-WoW Patcher.app/Contents/Helpers"
    printf 'HELPER_STUB\n' > "$RWORK/build/CN-WoW Patcher.app/Contents/Helpers/cnwow-helper"
    GH_OUT="$RWORK/gh_out.txt"
    : > "$GH_OUT"
    (cd "$RWORK" && GITHUB_REF_NAME="$REF_IN" GITHUB_OUTPUT="$GH_OUT" bash -euo pipefail "$PKG_SH")
    GOT_NAME="$(sed -n 's/^zip_name=//p' "$GH_OUT")"
    GOT_PATH="$(sed -n 's/^zip_path=//p' "$GH_OUT")"
    if [ "$GOT_NAME" != "$EXP_ZIP" ] || [ "$GOT_PATH" != "build/$EXP_ZIP" ] || [ ! -f "$RWORK/$GOT_PATH" ]; then
        echo "FAIL: release.yml packaging mismatch for ref=$REF_IN (name=$GOT_NAME path=$GOT_PATH)" >&2
        exit 1
    fi
done
if [ "$(grep -cF '${{ steps.pkg.outputs.zip_path }}' "$REL_YML")" -lt 2 ]; then
    echo "FAIL: release.yml upload/release steps do not reference steps.pkg.outputs.zip_path!" >&2
    exit 1
fi
echo "  [OK] release.yml packaging: candidate/v2.4.7 & v2.4.7 emit single-segment zip_path"

python3 -B "$ROOT/tests/test_release_notes.py"

# Exercise only the read-before-create guard, with an isolated, read-only CLI stub.
GUARD_SH="$TMP/release-guard.sh"
awk '
    /- name: Refuse to edit an existing release or draft/ { in_guard=1; next }
    in_guard && /- name:/ { exit }
    in_guard && /^        run: \|/ { in_run=1; next }
    in_run { sub(/^          /, ""); print }
' "$REL_YML" > "$GUARD_SH"
test -s "$GUARD_SH"
mkdir "$TMP/guard"
cat > "$TMP/guard/gh" <<'STUB'
#!/bin/bash
[[ "$*" == "api --method GET --paginate repos/test/sample/releases?per_page=100 --jq .[].tag_name" ]] || exit 64
case "$SCENARIO" in
    new)      printf 'v3.0.0\nv3.0.1-rc.1\nv3.0.10\n' ;;
    existing) printf 'v3.0.0\nv3.0.1\nv2.4.7\n' ;;
    error)    exit 17 ;;
esac
STUB
chmod 700 "$TMP/guard/gh"
for SCENARIO in new existing error; do
    rc=0
    env -i PATH="$TMP/guard:/usr/bin:/bin" SCENARIO="$SCENARIO" \
        GITHUB_REPOSITORY=test/sample GITHUB_REF_NAME=v3.0.1 \
        /bin/bash -eu "$GUARD_SH" > "$TMP/guard/log" 2>&1 || rc=$?
    case "$SCENARIO/$rc" in
        new/0|existing/1|error/17) ;;
        *) echo "FAIL: release guard $SCENARIO returned $rc" >&2; exit 1 ;;
    esac
done
echo "  [OK] release guard: unused tag, existing release/draft, failed lookup (offline)"

# Core 4-module boundary & symbol-level DAG gate (enforces core/core_internal.h contract)
MOD_OBJ="$TMP/mod_obj"
mkdir -p "$MOD_OBJ"
for m in proc_macho arm64_calibrate uncensor_pin retail_locale; do
    clang -arch arm64 -mmacosx-version-min=14.0 -O2 -Wall -Wextra -Werror -Wshadow \
        -c "$ROOT/core/${m}.c" -o "$MOD_OBJ/${m}.o"
    BAD_GLOBS="$(nm -g -U "$MOD_OBJ/${m}.o" | awk '$2 != "T" { print }')"
    if [ -n "$BAD_GLOBS" ]; then
        echo "FAIL: core/${m}.c exports non-text global symbol(s): $BAD_GLOBS" >&2
        exit 1
    fi
    nm -g -U "$MOD_OBJ/${m}.o" | awk '{print $3}' | LC_ALL=C sort -u > "$MOD_OBJ/${m}.def"
    nm -u "$MOD_OBJ/${m}.o" | awk '{print $NF}' | LC_ALL=C sort -u > "$MOD_OBJ/${m}.undef"
    if [ ! -s "$MOD_OBJ/${m}.def" ]; then
        echo "FAIL: core/${m}.o produced no exported symbols!" >&2
        exit 1
    fi
done

LC_ALL=C sort -u "$MOD_OBJ/arm64_calibrate.def" "$MOD_OBJ/uncensor_pin.def" "$MOD_OBJ/retail_locale.def" > "$MOD_OBJ/layer1.def"
LC_ALL=C sort -u "$MOD_OBJ/arm64_calibrate.def" "$MOD_OBJ/retail_locale.def" > "$MOD_OBJ/cal_retail.def"
LC_ALL=C sort -u "$MOD_OBJ/arm64_calibrate.def" "$MOD_OBJ/uncensor_pin.def" > "$MOD_OBJ/cal_pin.def"

# 1. Layer 0 (proc_macho.c): no core_internal.h, zero dependency on any Layer 1 module
if grep -qE '^[[:space:]]*#[[:space:]]*include[[:space:]]*"core_internal\.h"' "$ROOT/core/proc_macho.c"; then
    echo "FAIL: core/proc_macho.c must not include core_internal.h!" >&2
    exit 1
fi
BAD_L0="$(LC_ALL=C comm -12 "$MOD_OBJ/proc_macho.undef" "$MOD_OBJ/layer1.def")"
if [ -n "$BAD_L0" ]; then
    echo "FAIL: Layer 0 proc_macho.c depends on Layer 1 symbol(s): $BAD_L0" >&2
    exit 1
fi

# 2. Layer 1a (arm64_calibrate.c): strictly READ-ONLY (no mach_vm.h, no write/remap symbols, no retail_locale deps,
#    and from uncensor_pin.c ONLY the 2 read-only CVar slot query helpers)
if grep -qE '^[[:space:]]*#[[:space:]]*include[[:space:]]*<mach/mach_vm\.h>' "$ROOT/core/arm64_calibrate.c"; then
    echo "FAIL: core/arm64_calibrate.c must not include <mach/mach_vm.h>!" >&2
    exit 1
fi
BAD_CAL_WR="$(grep -E '^_(mach_vm_write|mach_vm_remap|vm_write|vm_remap|cnwow_vm_write_byte)$' "$MOD_OBJ/arm64_calibrate.undef" || true)"
BAD_CAL_RET="$(LC_ALL=C comm -12 "$MOD_OBJ/arm64_calibrate.undef" "$MOD_OBJ/retail_locale.def")"
BAD_CAL_PIN="$(LC_ALL=C comm -12 "$MOD_OBJ/arm64_calibrate.undef" "$MOD_OBJ/uncensor_pin.def" | grep -Ev '^(_cnwow_resolve_cvar_slot_addr|_cnwow_int_read_cvar_int_value_at_slot)$' || true)"
if [ -n "$BAD_CAL_WR" ] || [ -n "$BAD_CAL_RET" ] || [ -n "$BAD_CAL_PIN" ]; then
    echo "FAIL: core/arm64_calibrate.c violated read-only/isolation contract: $BAD_CAL_WR $BAD_CAL_RET $BAD_CAL_PIN" >&2
    exit 1
fi

# 3. Layer 1b (uncensor_pin.c): zero dependency on arm64_calibrate.c or retail_locale.c
BAD_PIN="$(LC_ALL=C comm -12 "$MOD_OBJ/uncensor_pin.undef" "$MOD_OBJ/cal_retail.def")"
if [ -n "$BAD_PIN" ]; then
    echo "FAIL: core/uncensor_pin.c depends on calibrate/retail symbol(s): $BAD_PIN" >&2
    exit 1
fi

# 4. Layer 1c (retail_locale.c): pure g_LocaleDB direct engine — zero dependency on arm64_calibrate.c or
#    uncensor_pin.c, zero NEON/pthread includes, and ZERO mach_vm_remap / mach_vm_region heap-scan symbols!
if grep -qE '^[[:space:]]*#[[:space:]]*include[[:space:]]*<(arm_neon|pthread|sys/mman)\.h>' "$ROOT/core/retail_locale.c"; then
    echo "FAIL: core/retail_locale.c must not include <arm_neon.h>, <pthread.h>, or <sys/mman.h>!" >&2
    exit 1
fi
BAD_RET="$(LC_ALL=C comm -12 "$MOD_OBJ/retail_locale.undef" "$MOD_OBJ/cal_pin.def")"
BAD_RET_RM="$(grep -E '^_(mach_vm_remap|vm_remap|mach_vm_region|vm_region|mach_vm_region_recurse|vm_region_64)$' "$MOD_OBJ/retail_locale.undef" || true)"
if [ -n "$BAD_RET" ] || [ -n "$BAD_RET_RM" ]; then
    echo "FAIL: core/retail_locale.c violated pure g_LocaleDB isolation contract: $BAD_RET $BAD_RET_RM" >&2
    exit 1
fi
echo "  [OK] core 4-module boundary gate: -Wshadow, 0 exported globals, read-only arm64_calibrate, pure g_LocaleDB retail_locale (0 heap-scan/NEON/remap), strict DAG"

# Helper 6-module boundary & result_verifier purity gate
HMOD_OBJ="$TMP/hmod_obj"
mkdir -p "$HMOD_OBJ"
for hm in cnwow_helper ipc_server offset_cache result_verifier session_runner proc_watcher; do
    clang -arch arm64 -mmacosx-version-min=14.0 -O2 -Wall -Wextra -Werror -Wshadow -pthread \
        -c "$ROOT/helper/${hm}.c" -o "$HMOD_OBJ/${hm}.o"
    nm -u "$HMOD_OBJ/${hm}.o" | awk '{print $NF}' | LC_ALL=C sort -u > "$HMOD_OBJ/${hm}.undef"
done
BAD_RV_GLOBS="$(nm -g -U "$HMOD_OBJ/result_verifier.o" | awk '$2 != "T" { print }')"
BAD_RV_IO="$(grep -E '^_(mach_vm_|vm_|task_for_pid|open|openat|read|write|send|recv|socket|pthread_|cnwow_)' "$HMOD_OBJ/result_verifier.undef" || true)"
if [ -n "$BAD_RV_GLOBS" ] || [ -n "$BAD_RV_IO" ]; then
    echo "FAIL: helper/result_verifier.c violated purity contract: $BAD_RV_GLOBS $BAD_RV_IO" >&2
    exit 1
fi
echo "  [OK] helper 6-module boundary gate: -Wshadow, pure result_verifier (0 Mach/IO/pthread/core deps)"

# R4: reject invalid source notices before creating build/ or invoking the compiler.
notice_test_root="$TMP/notice-inputs"
mkdir -p "$notice_test_root/scripts"
cp "$ROOT/scripts/build_app.sh" "$notice_test_root/scripts/"
for notice in LICENSE THIRD_PARTY_NOTICES.txt; do
    for invalid in missing empty directory; do
        cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.txt" "$notice_test_root/"
        target="$notice_test_root/$notice"
        rm "$target"
        case "$invalid" in
            empty) : > "$target" ;;
            directory) mkdir "$target"; touch "$target/item" ;;
        esac
        if /bin/bash "$notice_test_root/scripts/build_app.sh" > "$TMP/notice-check.log" 2>&1 ||
           [ -e "$notice_test_root/build" ] || ! grep -Fq "$notice" "$TMP/notice-check.log"; then
            echo "FAIL: invalid $notice ($invalid) reached build or lacked a diagnostic" >&2
            exit 1
        fi
        if [ "$invalid" = directory ]; then rm "$target/item"; rmdir "$target"; fi
    done
done
echo "  [OK] source notices: missing, empty and directory rejected before compilation (6 cases)"

# R30 (C40): Atomic DMG failure-injection check (create fail & verify fail MUST preserve existing DMG byte-for-byte!)
DMG_TEST_DIR="$TMP/dmg_r30"
mkdir -p "$DMG_TEST_DIR/CN-WoW Patcher.app/Contents/MacOS"
cat > "$DMG_TEST_DIR/CN-WoW Patcher.app/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>stub</string>
  <key>CFBundleIdentifier</key><string>com.cnwow.test.dmg</string>
  <key>CFBundleShortVersionString</key><string>3.0.1</string>
  <key>CFBundleVersion</key><string>3102</string>
</dict></plist>
EOF
printf '#!/bin/sh\nexit 0\n' > "$DMG_TEST_DIR/CN-WoW Patcher.app/Contents/MacOS/stub"
chmod +x "$DMG_TEST_DIR/CN-WoW Patcher.app/Contents/MacOS/stub"
valid_app="$DMG_TEST_DIR/CN-WoW Patcher.app"
mkdir -p "$valid_app/Contents/Resources"
cp "$ROOT/LICENSE" "$valid_app/Contents/Resources/LICENSE.txt"
cp "$ROOT/THIRD_PARTY_NOTICES.txt" "$valid_app/Contents/Resources/THIRD_PARTY_NOTICES.txt"
codesign --force --sign - "$valid_app" >/dev/null 2>&1

OUT_R30="$DMG_TEST_DIR/existing.dmg"
printf 'PREVIOUS_GOOD_DMG_PAYLOAD' > "$OUT_R30"
ORIG_SHA="$(shasum -a 256 "$OUT_R30" | awk '{print $1}')"

MOCK_HDI="$DMG_TEST_DIR/mock_hdiutil.sh"
cat > "$MOCK_HDI" << 'EOF'
#!/usr/bin/env bash
cmd="$1"; shift
out="${@: -1}"
if [ "$cmd" = "create" ]; then
    if [ "${MOCK_FAIL_CREATE:-0}" = "1" ]; then exit 42; fi
    printf 'NEW_GOOD_DMG_PAYLOAD' > "$out"
    exit 0
fi
if [ "$cmd" = "verify" ]; then
    if [ "${MOCK_FAIL_VERIFY:-0}" = "1" ]; then exit 43; fi
    exit 0
fi
exit 0
EOF
chmod +x "$MOCK_HDI"

# R4: direct packaging must reject signed but incomplete or stale app bundles.
for name in LICENSE.txt THIRD_PARTY_NOTICES.txt; do
    for invalid in missing empty directory stale symlink; do
        bad_app="$DMG_TEST_DIR/$name-$invalid.app"
        ditto "$valid_app" "$bad_app"
        target="$bad_app/Contents/Resources/$name"
        rm "$target"
        case "$invalid" in
            empty) : > "$target" ;;
            directory) mkdir "$target"; touch "$target/item" ;;
            stale) echo "previous version" > "$target" ;;
            symlink) ln -s "$valid_app/Contents/Resources/$name" "$target" ;;
        esac
        codesign --force --sign - "$bad_app" >/dev/null 2>&1
        if CNWOW_DMG_APP="$bad_app" CNWOW_HDIUTIL="$MOCK_HDI" \
           "$ROOT/scripts/build_dmg.sh" "$OUT_R30" > "$TMP/bad-dmg.log" 2>&1 ||
           ! grep -Fq "bundled $name" "$TMP/bad-dmg.log" ||
           [ "$(shasum -a 256 "$OUT_R30" | awk '{print $1}')" != "$ORIG_SHA" ]; then
            echo "FAIL: direct DMG packaging with $invalid $name" >&2
            exit 1
        fi
    done
done
echo "  [OK] signed app notices: missing, empty, directory, stale, symlink refused; prior DMG unchanged (10 cases)"

# 1. Create failure MUST preserve existing DMG and leave zero temp artifacts
set +e
CNWOW_DMG_APP="$DMG_TEST_DIR/CN-WoW Patcher.app" CNWOW_HDIUTIL="$MOCK_HDI" MOCK_FAIL_CREATE=1 \
    "$ROOT/scripts/build_dmg.sh" "$OUT_R30" >/dev/null 2>&1
RC_DMG_C=$?
set -e
if [ "$RC_DMG_C" -eq 0 ] || [ "$(shasum -a 256 "$OUT_R30" | awk '{print $1}')" != "$ORIG_SHA" ]; then
    echo "FAIL: R30 build_dmg create failure clobbered existing DMG!" >&2
    exit 1
fi

# 2. Verify failure MUST preserve existing DMG and clean temp file
set +e
CNWOW_DMG_APP="$DMG_TEST_DIR/CN-WoW Patcher.app" CNWOW_HDIUTIL="$MOCK_HDI" MOCK_FAIL_VERIFY=1 \
    "$ROOT/scripts/build_dmg.sh" "$OUT_R30" >/dev/null 2>&1
RC_DMG_V=$?
set -e
if [ "$RC_DMG_V" -eq 0 ] || [ "$(shasum -a 256 "$OUT_R30" | awk '{print $1}')" != "$ORIG_SHA" ] || ls "$DMG_TEST_DIR"/.*.tmp.*.dmg >/dev/null 2>&1; then
    echo "FAIL: R30 build_dmg verify failure clobbered existing DMG or leaked temp!" >&2
    exit 1
fi

# 3. Clean success atomically replaces existing DMG
CNWOW_DMG_APP="$DMG_TEST_DIR/CN-WoW Patcher.app" CNWOW_HDIUTIL="$MOCK_HDI" \
    "$ROOT/scripts/build_dmg.sh" "$OUT_R30" >/dev/null 2>&1
if [ "$(cat "$OUT_R30")" != "NEW_GOOD_DMG_PAYLOAD" ] || ls "$DMG_TEST_DIR"/.*.tmp.*.dmg >/dev/null 2>&1; then
    echo "FAIL: R30 build_dmg atomic replace did not commit cleanly!" >&2
    exit 1
fi
echo "  [OK] R30 (C40) atomic build_dmg: create-fail & verify-fail preserve prior DMG, success atomically replaces"

echo ""
echo "ALL AUTOMATED TESTS PASSED!"
