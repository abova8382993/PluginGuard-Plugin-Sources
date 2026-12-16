import argparse
import hashlib
import json
import shutil
import tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
def main():
    parser = argparse.ArgumentParser(description='Export the pinned PluginGuard sources without private workspace files')
    parser.add_argument('output', type=Path, help='new directory for the public sources')
    args = parser.parse_args()
    target = args.output.absolute()
    if target.exists() or target.is_symlink():
        parser.error('output already exists')
    lock = json.loads((ROOT / 'pluginguard/release.json').read_text())
    names = set(lock['sources']) | {'README.md', 'BUILD.md', 'pluginguard/release.json', 'pluginguard/scripts/reproduce.py', 'pluginguard/scripts/export_sources.py', 'pluginguard/pgplugin/.elyxbuilder/config.yml', 'pluginguard/native/pg_accel/pgo/README.md', 'pluginguard/native/pg_accel/pgo/SHA256SUMS'}
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='pg-export-') as tmp:
        stage = Path(tmp)
        for name in sorted(names):
            src = ROOT / name
            raw = src.read_bytes()
            if name in lock['sources'] and hashlib.sha256(raw).hexdigest() != lock['sources'][name]:
                raise ValueError('Source changed: ' + name)
            dest = stage / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        (stage / '.gitignore').write_text('.venv/\n__pycache__/\n*.pyc\n*.profraw\nbuild_guard_dex/out/\npluginguard/builds/\npluginguard/pgplugin/.elyxbuilder/cache/\npluginguard/pgplugin/.elyxbuilder/stats.yml\npluginguard/pgplugin/res/native/host/\npluginguard/pgplugin/res/native/arm64-v8a/*.so\npluginguard/pgplugin/res/bridge.dex.gz\npluginguard/pgplugin/model/\npluginguard/pgplugin/model_backup_*/\npluginguard/model/\npluginguard/model_backup_*/\nplugin_guard_model/\nanalysis/\nreports/\nsamples/\ntests/\npluginguard/debug/\npluginguard/scripts/*debug*\n.agents/\n.opencode/\n', encoding='ascii')
        target.mkdir()
        try:
            shutil.copytree(stage, target, dirs_exist_ok=True)
        except BaseException:
            shutil.rmtree(target)
            raise
    print(json.dumps({'ok': True, 'directory': str(target), 'files': len(names) + 1}))
if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit('fail: ' + str(error))
