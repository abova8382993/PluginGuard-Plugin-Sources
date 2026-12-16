import argparse
import ctypes
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / 'pluginguard/release.json'
NATIVE = 'pgplugin/res/native/arm64-v8a/'
def digest(path):
    with path.open('rb') as src:
        return hashlib.file_digest(src, 'sha256').hexdigest()
def require(ok, message):
    if not ok:
        raise ValueError(message)
def header_hash(folder):
    value = hashlib.sha256()
    for path in sorted(folder.rglob('*.h')):
        value.update(path.relative_to(folder).as_posix().encode() + b'\0' + bytes.fromhex(digest(path)))
    return value.hexdigest()
def run(args, cwd, env, data=None):
    result = subprocess.run(list(map(str, args)), cwd=cwd, env=env, input=data, capture_output=True, text=True)
    if result.returncode:
        raise ValueError(f'{Path(args[0]).name}: {(result.stderr or result.stdout).strip()[-2000:]}')
def check_tools(args, lock):
    tools = lock['tools']
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64', 'Linux x86-64 required')
    require(sys.implementation.name == 'cpython' and platform.python_version() == tools['python'], 'Expected CPython ' + tools['python'])
    require(zlib.ZLIB_RUNTIME_VERSION == tools['zlib'], 'Expected zlib ' + tools['zlib'])
    require(importlib.metadata.version('Cython') == tools['cython'], 'Expected Cython ' + tools['cython'])
    require(header_hash(args.python_include) == tools['python_headers_sha256'], 'CPython headers differ')
    props = args.ndk / 'source.properties'
    require(props.is_file() and 'Pkg.Revision = ' + tools['ndk'] in props.read_text(), 'Expected Android NDK ' + tools['ndk'])
    llvm = args.ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin'
    paths = {'clang': llvm / 'clang', 'lld': llvm / 'ld.lld', 'android_jar': args.android_jar, 'r8': args.r8}
    with ThreadPoolExecutor(max_workers=4) as pool:
        hashes = dict(zip(paths, pool.map(digest, paths.values())))
    for name, value in hashes.items():
        require(value == tools[name + '_sha256'], name + ' differs from release toolchain')
    compressor = ctypes.CDLL(str(args.dex_zlib))
    compressor.zlibVersion.restype = ctypes.c_char_p
    require(compressor.zlibVersion().decode() == tools['dex_zlib_abi'], 'Expected DEX compressor ' + tools['dex_zlib_abi'])
    for name in ('java', 'javac', 'jar'):
        require((args.jdk / 'bin' / name).is_file(), 'Missing JDK tool: ' + name)
    version = subprocess.run([str(args.jdk / 'bin/javac'), '-version'], capture_output=True, text=True, check=True)
    require((version.stdout + version.stderr).strip() == tools['javac'], 'Expected ' + tools['javac'])
    return llvm
def stage_sources(stage, lock):
    for name, expected in lock['sources'].items():
        path = ROOT / name
        require(digest(path) == expected, 'Source changed: ' + name)
        dest = stage / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
    for entry in lock['entries']:
        if entry['name'].endswith('.pyc'):
            path = stage / 'pluginguard' / entry['name'][:-1]
            os.utime(path, (entry['source_mtime'], entry['source_mtime']))
def build_argus(stage, llvm, env):
    pg = stage / 'pluginguard'
    output = pg / NATIVE / 'libargusaccellib.so'
    output.parent.mkdir(parents=True, exist_ok=True)
    run(['bash', pg / 'scripts/build_native.sh', '--pgo-use-full', output, pg / 'native/pg_accel/pgo/argus.profdata'], pg, env)
def build_ast(stage, llvm, env, include):
    pg = stage / 'pluginguard'
    work = stage / 'ast'
    work.mkdir()
    shutil.copyfile(pg / 'pgplugin/src/core/ast_eval.py', work / 'argus_ast.py')
    shutil.copyfile(pg / 'native/pg_accel/argus_ast.pxd', work / 'argus_ast.pxd')
    run([sys.executable, '-B', '-m', 'cython', '-3', '--directive', 'boundscheck=True,wraparound=True,cdivision=True,initializedcheck=False', work / 'argus_ast.py', '-o', work / 'argus_ast.c'], work, env)
    clang = llvm / 'aarch64-linux-android26-clang'
    run([clang, '-x', 'c', '-shared', '-Wl,-soname,libpython3.11.so', '-o', work / 'libpython3.11.so', '-'], work, env, '')
    output = pg / NATIVE / 'argus_ast.so'
    output.parent.mkdir(parents=True, exist_ok=True)
    run([clang, '-O3', '-flto=thin', '-fPIC', '-shared', '-march=armv8-a+crc', '-mtune=cortex-a76', '-fno-math-errno', '-fno-trapping-math', '-fomit-frame-pointer', '-DNDEBUG', '-s', '-Wl,--no-as-needed', '-L' + str(work), '-lpython3.11', '-Wl,--allow-shlib-undefined', '-Wl,--gc-sections', '-Wl,--icf=all', '-I' + str(include), work / 'argus_ast.c', '-o', output], work, env)
def build_dex(stage, env, library, expected):
    run([sys.executable, '-B', stage / 'build_guard_dex/build_dex.py'], stage, env)
    data = (stage / 'build_guard_dex/out/classes.dex').read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected, 'Uncompressed DEX differs from release')
    lib = ctypes.CDLL(str(library))
    lib.compressBound.argtypes = [ctypes.c_ulong]
    lib.compressBound.restype = ctypes.c_ulong
    lib.compress2.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int]
    lib.compress2.restype = ctypes.c_int
    size = ctypes.c_ulong(lib.compressBound(len(data)))
    packed = ctypes.create_string_buffer(size.value)
    require(lib.compress2(packed, ctypes.byref(size), data, len(data), 9) == 0, 'DEX compression failed')
    (stage / 'pluginguard/pgplugin/res/bridge.dex.gz').write_bytes(packed.raw[:size.value])
def build_pyc(stage, lock, env):
    pg = stage / 'pluginguard'
    for entry in lock['entries']:
        if entry['name'].endswith('.pyc'):
            out = pg / entry['name']
            src = Path(str(out)[:-1])
            name = entry['name'][len('pgplugin/src/'):-1]
            command = f'import py_compile;py_compile.compile({str(src)!r},cfile={str(out)!r},dfile={name!r},doraise=True,optimize={lock["optimize"]},invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)'
            run([sys.executable, '-B', '-c', command], pg, env)
def pack(stage, lock):
    output = stage / 'PluginGuard.elyx'
    with zipfile.ZipFile(output, 'x') as archive:
        for entry in lock['entries']:
            name = entry['name']
            data = b'' if name.endswith('/') else (stage / 'pluginguard' / name).read_bytes()
            actual = hashlib.sha256(data).hexdigest()
            require(len(data) == entry['bytes'] and actual == entry['sha256'], f'Artifact differs: {name}: {actual}')
            info = zipfile.ZipInfo(name, tuple(entry['date_time']))
            for key, value in lock['zip_defaults'].items():
                setattr(info, key, value)
            for key, value in entry.get('zip', {}).items():
                setattr(info, key, value)
            archive.writestr(info, data)
    require(output.stat().st_size == lock['archive']['bytes'] and digest(output) == lock['archive']['sha256'], 'ELYX archive differs from release')
    return output
def save(output, target, lock):
    target.parent.mkdir(parents=True, exist_ok=True)
    target.mkdir()
    try:
        shutil.copyfile(output, target / output.name)
        sums = lock['archive']['sha256'] + '  PluginGuard.elyx\n'
        (target / 'SHA256SUMS').write_text(sums, encoding='ascii')
    except BaseException:
        shutil.rmtree(target)
        raise
def main():
    sdk = Path(os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT') or Path.home() / 'Android/Sdk')
    parser = argparse.ArgumentParser(description='Rebuild the pinned PluginGuard release from source and verify its SHA-256')
    parser.add_argument('--ndk', type=Path, default=os.environ.get('ANDROID_NDK_HOME') or sdk / 'ndk/29.0.14206865')
    parser.add_argument('--jdk', type=Path, required=not bool(os.environ.get('JAVA_HOME')), default=os.environ.get('JAVA_HOME'))
    parser.add_argument('--android-jar', type=Path, default=os.environ.get('ANDROID_JAR') or sdk / 'platforms/android-37.0/android.jar')
    parser.add_argument('--r8', type=Path, default=os.environ.get('R8_JAR') or sdk / 'cmdline-tools/12.0/lib/r8.jar')
    parser.add_argument('--dex-zlib', type=Path, default='/usr/lib/libz.so.1', help='release zlib-ng shared library for DEX compression')
    parser.add_argument('--python-include', type=Path, default=sysconfig.get_path('include'))
    parser.add_argument('--output', type=Path, required=True, help='new directory for PluginGuard.elyx and SHA256SUMS')
    args = parser.parse_args()
    for name in ('ndk', 'jdk', 'android_jar', 'r8', 'dex_zlib', 'python_include', 'output'):
        setattr(args, name, getattr(args, name).absolute())
    require(not args.output.exists() and not args.output.is_symlink(), 'Output already exists: ' + str(args.output))
    started = time.monotonic()
    lock = json.loads(LOCK.read_text())
    print('1/4 toolchain', flush=True)
    llvm = check_tools(args, lock)
    print('2/4 source inputs', flush=True)
    with tempfile.TemporaryDirectory(prefix='pg-reproduce-') as tmp:
        stage = Path(tmp)
        stage_sources(stage, lock)
        env = dict(os.environ, NDK_BIN=str(llvm), ANDROID_JAR=str(args.android_jar), R8_JAR=str(args.r8), JAVA_HOME=str(args.jdk), PATH=str(args.jdk / 'bin') + os.pathsep + os.environ['PATH'], PYTHONHASHSEED='0', PYTHONDONTWRITEBYTECODE='1', TMPDIR=str(stage), TZ='UTC', LC_ALL='C')
        for key in ('JAVA_TOOL_OPTIONS', 'JDK_JAVA_OPTIONS', '_JAVA_OPTIONS', 'CLASSPATH', 'CFLAGS', 'CXXFLAGS', 'CPPFLAGS', 'LDFLAGS', 'CPATH', 'C_INCLUDE_PATH', 'CPLUS_INCLUDE_PATH', 'LIBRARY_PATH', 'SOURCE_DATE_EPOCH', 'PYTHONPATH', 'PYTHONHOME'):
            env.pop(key, None)
        print('3/4 compile', flush=True)
        with ThreadPoolExecutor(max_workers=3) as pool:
            jobs = {pool.submit(build_argus, stage, llvm, env): 'Argus', pool.submit(build_ast, stage, llvm, env, args.python_include): 'Cython', pool.submit(build_dex, stage, env, args.dex_zlib, lock['dex_sha256']): 'DEX'}
            build_pyc(stage, lock, env)
            print('PYC ok', flush=True)
            for job in as_completed(jobs):
                job.result()
                print(jobs[job] + ' ok', flush=True)
        print('4/4 archive', flush=True)
        output = pack(stage, lock)
        save(output, args.output, lock)
    print(json.dumps({'ok': True, 'archive': str(args.output / 'PluginGuard.elyx'), 'sha256': lock['archive']['sha256'], 'seconds': round(time.monotonic() - started, 3)}), flush=True)
if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError, importlib.metadata.PackageNotFoundError) as error:
        raise SystemExit('fail: ' + str(error))
