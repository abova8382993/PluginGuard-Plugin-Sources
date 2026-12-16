#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
if [ -z "$NDK_BIN" ]; then
    NDK="${ANDROID_NDK_HOME:-$SDK/ndk/android-ndk-r29}"
    if [ -z "$ANDROID_NDK_HOME" ] && [ ! -d "$NDK" ]; then
        NDK="$SDK/ndk/android-ndk-r27c"
    fi
    NDK_BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
fi
output=pgplugin/res/native/arm64-v8a/libargusaccellib.so
flags=()
case "$1" in
    --pgo-gen|--pgo-use|--pgo-use-full)
        output="${2:?Expected absolute output path}"
        [[ "$output" == /* && ! -e "$output" ]] || exit 1
        if [[ "$1" == --pgo-gen ]]; then
            tmp="$(mktemp -d)"
            trap 'rm -rf "$tmp"' EXIT
            "$NDK_BIN/aarch64-linux-android26-clang++" -O2 -fPIC -fvisibility=hidden -I native/pg_accel -c debug/argus_pgo.cpp -o "$tmp/profile.o"
            flags=(-fprofile-generate -fprofile-update=atomic -mllvm -disable-vp -Wl,-z,nostart-stop-gc -Wl,--exclude-libs,ALL "$tmp/profile.o")
        else
            profile="${3:?Expected profile path}"
            covered="$("$NDK_BIN/llvm-profdata" show --covered --all-functions "$profile")"
            required=(pg_model_load pg_eval_v4_sparse eval_v4_one v4_worker)
            if [[ "$1" == --pgo-use-full ]]; then
                required+=(pg_accel_init pg_calc_entropy pg_scan_dex dx_sec_run dx_worker pg_scan_so pg_xor_deobf)
            fi
            for fn in "${required[@]}"; do
                if [[ "$covered" != *"$fn"* ]]; then
                    echo "Incomplete Argus profile, missing activity in $fn" >&2
                    exit 1
                fi
            done
            flags=("-fprofile-use=$profile" -mllvm -disable-vp -Werror=profile-instr-out-of-date -Werror=profile-instr-unprofiled)
        fi ;;
    '') mkdir -p pgplugin/res/native/arm64-v8a ;;
    *) exit 2 ;;
esac
"$NDK_BIN/aarch64-linux-android26-clang++" -O3 -flto=full -fPIC -shared -std=c++20 \
    -march=armv8-a+crc -mtune=cortex-a76 \
    -fvisibility=hidden -fvisibility-inlines-hidden \
    -fno-exceptions -fno-rtti \
    -fomit-frame-pointer -fstrict-aliasing \
    -fno-math-errno -fno-trapping-math \
    -fno-signed-zeros -freciprocal-math -fassociative-math -ffp-contract=fast \
    -fvectorize -fslp-vectorize -DNDEBUG -s \
    -Wl,--lto-O3 -Wl,-O3 -Wl,-Bsymbolic -Wl,--gc-sections -Wl,--icf=all -Wl,--hash-style=gnu \
    -Wl,--as-needed,-soname,libargusaccellib.so -I native/pg_accel \
    -o "$output" native/pg_accel/pg_accel.cpp "${flags[@]}" -lz
echo "built: $output ($(stat -c%s "$output") bytes)"
if [[ -n "$1" ]]; then exit 0; fi

PY311_INC="$(ls -d "$HOME"/.local/share/uv/python/cpython-3.11.*/include/python3.11 2>/dev/null | head -n 1)"
CYTHON_BIN="${CYTHON_BIN:-$PWD/../.venv/bin/cython}"
if [ -n "$PY311_INC" ] && [ -x "$CYTHON_BIN" ]; then
    CY_TMP="$(mktemp -d)"
    trap 'rm -rf "$CY_TMP"' EXIT
    cp pgplugin/src/core/ast_eval.py "$CY_TMP/argus_ast.py"
    cp native/pg_accel/argus_ast.pxd "$CY_TMP/argus_ast.pxd"
    "$CYTHON_BIN" -3 --directive boundscheck=True,wraparound=True,cdivision=True,initializedcheck=False "$CY_TMP/argus_ast.py" -o "$CY_TMP/argus_ast.c"
    echo "" | "$NDK_BIN/aarch64-linux-android26-clang" -x c -shared -Wl,-soname,libpython3.11.so -o "$CY_TMP/libpython3.11.so" -
    "$NDK_BIN/aarch64-linux-android26-clang" -O3 -flto=thin -fPIC -shared \
        -march=armv8-a+crc -mtune=cortex-a76 \
        -fno-math-errno -fno-trapping-math -fomit-frame-pointer -DNDEBUG -s \
        -Wl,--no-as-needed -L"$CY_TMP" -lpython3.11 -Wl,--allow-shlib-undefined -Wl,--gc-sections -Wl,--icf=all \
        -I"$PY311_INC" "$CY_TMP/argus_ast.c" -o pgplugin/res/native/arm64-v8a/argus_ast.so
    echo "built: pgplugin/res/native/arm64-v8a/argus_ast.so ($(stat -c%s pgplugin/res/native/arm64-v8a/argus_ast.so) bytes)"
fi
