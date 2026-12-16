import glob
import os
import shutil
import struct
import subprocess
import tempfile
import zlib

ROOT = os.path.dirname(os.path.abspath(__file__))
WS = os.path.dirname(ROOT)
SRC_DIR = os.path.join(ROOT, "src")
OUT_DEX = os.path.join(ROOT, "out", "classes.dex")
OUT_B64 = os.path.join(ROOT, "out", "dex_base64.txt")
RES_GZ = os.path.join(WS, "pluginguard", "pgplugin", "res", "bridge.dex.gz")

SDK = os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT') or os.path.expanduser('~/Android/Sdk')
ANDROID_JAR = os.environ.get('ANDROID_JAR') or os.path.join(SDK, 'platforms', 'android-34', 'android.jar')
R8_JAR = os.environ.get('R8_JAR') or os.path.join(SDK, 'cmdline-tools', 'latest', 'lib', 'r8.jar')
if not os.environ.get('ANDROID_JAR') and not os.path.isfile(ANDROID_JAR):
    platforms = glob.glob(os.path.join(SDK, 'platforms', 'android-*', 'android.jar'))
    versions = {os.path.basename(os.path.dirname(p))[8:]: p for p in platforms}
    installed = {tuple(map(int, v.split('.'))): p for v, p in versions.items() if all(i.isdigit() for i in v.split('.'))}
    if installed:
        ANDROID_JAR = installed[max(installed)]

PG_RULES = """-dontobfuscate
-dontwarn **
-allowaccessmodification
-keepattributes SourceFile,LineNumberTable
-keep class ni.dekma.**.*Bridge {
    public <init>();
    public static <methods>;
}
-keep interface ni.dekma.plugin_guard.DexHookBridge$Callback {
    <methods>;
}
-keep interface ni.dekma.plugin_guard.SheetCallback {
    <methods>;
}
-keep class * extends de.robv.android.xposed.XC_MethodHook {
    <init>(...);
    protected void beforeHookedMethod(de.robv.android.xposed.XC_MethodHook$MethodHookParam);
    protected void afterHookedMethod(de.robv.android.xposed.XC_MethodHook$MethodHookParam);
}
"""

def dex_type_descriptors(dex_bytes):
    if len(dex_bytes) < 112 or dex_bytes[:4] != b"dex\n":
        raise RuntimeError("invalid dex header")
    str_sz, str_off, type_sz, type_off = struct.unpack_from("<4I", dex_bytes, 56)
    strings = []
    for i in range(str_sz):
        off = struct.unpack_from("<I", dex_bytes, str_off + i * 4)[0]
        p = off
        while p < len(dex_bytes) and (dex_bytes[p] & 0x80):
            p += 1
        p += 1
        end = dex_bytes.find(b"\x00", p)
        strings.append(dex_bytes[p:end].decode("utf-8", errors="replace"))
    class_defs_sz, class_defs_off = struct.unpack_from("<2I", dex_bytes, 96)
    defined = []
    for i in range(class_defs_sz):
        cidx = struct.unpack_from("<I", dex_bytes, class_defs_off + i * 32)[0]
        tidx = struct.unpack_from("<I", dex_bytes, type_off + cidx * 4)[0]
        defined.append(strings[tidx])
    return defined, strings

def build():
    if not os.path.isfile(ANDROID_JAR):
        raise FileNotFoundError(ANDROID_JAR)
    if not os.path.isfile(R8_JAR):
        raise FileNotFoundError(R8_JAR)

    stub_files = sorted(glob.glob(os.path.join(SRC_DIR, "de", "robv", "android", "xposed", "*.java")))
    app_files = sorted(glob.glob(os.path.join(SRC_DIR, "ni", "dekma", "plugin_guard", "*.java")))
    if not stub_files or not app_files:
        raise RuntimeError("missing java sources")

    tmp = tempfile.mkdtemp(prefix="dex_build_")
    try:
        stub_cls = os.path.join(tmp, "stub_cls")
        app_cls = os.path.join(tmp, "app_cls")
        r8_out = os.path.join(tmp, "r8_out")
        os.makedirs(stub_cls, exist_ok=True)
        os.makedirs(app_cls, exist_ok=True)
        os.makedirs(r8_out, exist_ok=True)
        stubs_jar = os.path.join(tmp, "stubs.jar")
        rules_pg = os.path.join(tmp, "r8_rules.pg")
        with open(rules_pg, "w", encoding="utf-8") as f:
            f.write(PG_RULES)

        subprocess.run(
            ["javac", "--release", "8", "-g:none", "-cp", ANDROID_JAR, "-d", stub_cls] + stub_files,
            check=True,
        )
        subprocess.run(["jar", "cf", stubs_jar, "-C", stub_cls, "."], check=True)
        subprocess.run(
            ["javac", "--release", "8", "-g:none", "-cp", os.pathsep.join((ANDROID_JAR, stubs_jar)), "-d", app_cls] + app_files,
            check=True,
        )

        class_list = []
        for root_dir, _, files in os.walk(app_cls):
            for fn in sorted(files):
                if fn.endswith(".class"):
                    class_list.append(os.path.join(root_dir, fn))

        r8_cmd = [
            "java", "-cp", R8_JAR, "com.android.tools.r8.R8",
            "--release", "--min-api", "26",
            "--lib", ANDROID_JAR,
            "--classpath", stubs_jar,
            "--pg-conf", rules_pg,
            "--output", r8_out,
        ] + class_list
        subprocess.run(r8_cmd, check=True)

        dex_path = os.path.join(r8_out, "classes.dex")
        with open(dex_path, "rb") as f:
            dex_bytes = f.read()

        defined, strings = dex_type_descriptors(dex_bytes)
        required = [
            "Lni/dekma/plugin_guard/VectorScannerBridge;",
            "Lni/dekma/plugin_guard/PluginGuardHookBridge;",
            "Lni/dekma/plugin_guard/DexHookBridge;",
            "Lni/dekma/plugin_guard/DexHookBridge$Callback;",
            "Lni/dekma/plugin_guard/SheetCallback;",
        ]
        for req in required:
            if req not in defined:
                raise RuntimeError(f"missing kept class: {req}")
        for cls_name in defined:
            if cls_name.startswith("Lde/robv/"):
                raise RuntimeError(f"stub bundled into dex: {cls_name}")
        for m in ("evaluateV4Sparse", "loadModel", "install", "uninstall", "setCallbackHandler"):
            if m not in strings:
                raise RuntimeError(f"missing method string: {m}")

        gz_bytes = zlib.compress(dex_bytes, 9)
        os.makedirs(os.path.dirname(OUT_DEX), exist_ok=True)
        with open(OUT_DEX, "wb") as f:
            f.write(dex_bytes)
        if os.path.exists(OUT_B64):
            os.remove(OUT_B64)
        os.makedirs(os.path.dirname(RES_GZ), exist_ok=True)
        with open(RES_GZ, "wb") as f:
            f.write(gz_bytes)

        print(f"dex={len(dex_bytes)} gz={len(gz_bytes)} classes={len(defined)}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    build()
