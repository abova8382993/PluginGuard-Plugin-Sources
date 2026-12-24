#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
NDK="${ANDROID_NDK_HOME:-$SDK/ndk/android-ndk-r29}"
if [ -z "$ANDROID_NDK_HOME" ] && [ ! -d "$NDK" ]; then
    NDK="$SDK/ndk/android-ndk-r27c"
fi
NDK_PREBUILT="$NDK/toolchains/llvm/prebuilt/linux-x86_64"
NDK_BIN="${NDK_BIN:-$NDK_PREBUILT/bin}"
SYSROOT="$NDK_PREBUILT/sysroot"
RT_LIB="$(ls -1 "$NDK_PREBUILT"/lib/clang/*/lib/linux/libclang_rt.builtins-aarch64-android.a 2>/dev/null | head -n 1)"
USE_SYS_CLANG=0
if [ "${USE_NDK_CLANG:-0}" != "1" ] && [ -d "$SYSROOT" ] && [ -f "$RT_LIB" ] && command -v clang++ >/dev/null 2>&1 && command -v clang >/dev/null 2>&1 && command -v ld.lld >/dev/null 2>&1 && command -v llvm-profdata >/dev/null 2>&1; then
    SYS_MAJOR="$(clang++ --version | sed -n 's/.*clang version \([0-9][0-9]*\).*/\1/p' | head -n 1)"
    if [ -n "$SYS_MAJOR" ] && [ "$SYS_MAJOR" -ge 23 ]; then
        USE_SYS_CLANG=1
    fi
fi
if [ "$USE_SYS_CLANG" = "1" ]; then
    CXX="clang++"
    CC="clang"
    PROFDATA="llvm-profdata"
    TARGET_FLAGS=(--target=aarch64-linux-android26 "--sysroot=$SYSROOT")
    LINK_RT=(-fuse-ld=lld -rtlib=compiler-rt -nodefaultlibs)
    TAIL_LIBS=(-lz -lm -lc "$RT_LIB")
    AST_LIBS=(-lm -lc "$RT_LIB")
else
    CXX="$NDK_BIN/aarch64-linux-android26-clang++"
    CC="$NDK_BIN/aarch64-linux-android26-clang"
    PROFDATA="$NDK_BIN/llvm-profdata"
    TARGET_FLAGS=()
    LINK_RT=()
    TAIL_LIBS=(-lz)
    AST_LIBS=()
fi
output=pgplugin/res/native/arm64-v8a/libargusaccellib.so
compile_flags=()
link_flags=()
pgo_split=0
case "$1" in
    --pgo-gen|--pgo-use|--pgo-use-full)
        output="${2:?Expected absolute output path}"
        [[ "$output" == /* && ! -e "$output" ]] || exit 1
        if [[ "$1" == --pgo-gen ]]; then
            tmp="$(mktemp -d)"
            trap 'rm -rf "$tmp"' EXIT
            "$CXX" "${TARGET_FLAGS[@]}" -O2 -fPIC -fvisibility=hidden -I native/pg_accel -c "../PGO collect/argus_pgo.cpp" -o "$tmp/profile.o"
            if [ "$USE_SYS_CLANG" = "1" ]; then
                pgo_split=1
                compile_flags=(-fprofile-generate -fprofile-update=atomic -mllvm -disable-vp)
                link_flags=(-Wl,-z,nostart-stop-gc -Wl,--exclude-libs,ALL "$tmp/profile.o")
            else
                compile_flags=(-fprofile-generate -fprofile-update=atomic -mllvm -disable-vp)
                link_flags=(-fprofile-generate -Wl,-z,nostart-stop-gc -Wl,--exclude-libs,ALL "$tmp/profile.o")
            fi
        else
            profile="${3:?Expected profile path}"
            covered="$("$PROFDATA" show --covered --all-functions "$profile")"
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
            compile_flags=("-fprofile-use=$profile" -mllvm -disable-vp -Werror=profile-instr-out-of-date -Werror=profile-instr-unprofiled)
        fi ;;
    '') mkdir -p pgplugin/res/native/arm64-v8a ;;
    *) exit 2 ;;
esac
common_cxx=("${TARGET_FLAGS[@]}" -O3 -flto=full -fPIC -std=c++20 \
    -march=armv8-a+crc -mtune=cortex-x1 \
    -fvisibility=hidden -fvisibility-inlines-hidden \
    -fno-exceptions -fno-rtti \
    -fomit-frame-pointer -fstrict-aliasing \
    -fno-math-errno -fno-trapping-math \
    -fno-signed-zeros -freciprocal-math -fassociative-math -ffp-contract=fast \
    -fvectorize -fslp-vectorize -DNDEBUG)
common_ld=("${LINK_RT[@]}" -shared -s \
    -Wl,--lto-O3 -Wl,-O3 -Wl,-Bsymbolic -Wl,--gc-sections -Wl,--icf=all -Wl,--hash-style=gnu \
    -Wl,--as-needed,-soname,libargusaccellib.so)
if [ "$pgo_split" = "1" ]; then
    "$CXX" "${common_cxx[@]}" "${compile_flags[@]}" -I native/pg_accel -c native/pg_accel/pg_accel.cpp -o "$tmp/pg_accel.o"
    "$CXX" "${TARGET_FLAGS[@]}" -O3 -flto=full -fPIC "${common_ld[@]}" -o "$output" "$tmp/pg_accel.o" "${link_flags[@]}" "${TAIL_LIBS[@]}"
else
    "$CXX" "${common_cxx[@]}" "${compile_flags[@]}" "${common_ld[@]}" -I native/pg_accel -o "$output" native/pg_accel/pg_accel.cpp "${link_flags[@]}" "${TAIL_LIBS[@]}"
fi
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
    if [ "$USE_SYS_CLANG" = "1" ]; then
        echo "" | "$CC" "${TARGET_FLAGS[@]}" -x c -shared -nostdlib -fuse-ld=lld -Wl,-soname,libpython3.11.so -o "$CY_TMP/libpython3.11.so" -
    else
        echo "" | "$CC" -x c -shared -Wl,-soname,libpython3.11.so -o "$CY_TMP/libpython3.11.so" -
    fi
    "$CC" "${TARGET_FLAGS[@]}" "${LINK_RT[@]}" -O3 -flto=thin -fPIC -shared \
        -march=armv8-a+crc -mtune=cortex-x1 \
        -fno-math-errno -fno-trapping-math -fomit-frame-pointer -DNDEBUG -s \
        -Wl,--no-as-needed -L"$CY_TMP" -lpython3.11 -Wl,--allow-shlib-undefined -Wl,--gc-sections -Wl,--icf=all \
        -I"$PY311_INC" "$CY_TMP/argus_ast.c" "${AST_LIBS[@]}" -o pgplugin/res/native/arm64-v8a/argus_ast.so
    echo "built: pgplugin/res/native/arm64-v8a/argus_ast.so ($(stat -c%s pgplugin/res/native/arm64-v8a/argus_ast.so) bytes)"
fi
