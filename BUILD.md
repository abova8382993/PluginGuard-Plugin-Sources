Тут нейрослоп кому не похер

# Проверка сборки PluginGuard 3.0

Команда ниже заново компилирует обе Android-библиотеки `.so`, Java/DEX и 42 Python-модуля, затем собирает `PluginGuard.elyx`. Ожидаемый результат — существующий релиз размером 870 690 байт:

```text
d80c654aa18cc2350c3f0afab3aff09395aabf36d3ca187d1b63b03169b21c9d
```

Сборщик читает опубликованные исходники, ресурсы данных, PGO-профиль и [манифест релиза](pluginguard/release.json). Готовые `.so`, DEX, `.pyc` и исходный релизный `.elyx` для сборки не нужны. Обучение модели, датасеты, debug-плагин, тесты и результаты профилирования для запуска не требуются. Модель загружается плагином отдельно и в проверяемый архив не входит.

## Окружение

Используется Linux x86-64. `bash` и JDK должны быть доступны на машине; Python и Cython можно запускать через `uv` без создания окружения в репозитории.

| Компонент | Версия |
|---|---|
| CPython | [3.11.18, standalone build 20261110](https://github.com/astral-sh/python-build-standalone/releases/download/20261110/cpython-3.11.18%2B20261110-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz) |
| zlib в CPython | 1.4 |
| Сжатие DEX | zlib-ng 2.3.3, совместимый zlib ABI `1.3.1.zlib-ng` |
| Cython | 3.3.2 |
| Android NDK | [r29, `29.0.14206865`, Linux x86-64](https://dl.google.com/android/repository/android-ndk-r29-linux.zip) |
| Clang / LLD | Android LLVM 21.0.0, r563880c, из NDK r29 |
| Android platform | [`android-37.0`, revision 2](https://dl.google.com/android/repository/platform-37.0_r02.zip) |
| R8 | 8.2.33, JAR из [Android command-line tools 12.0](https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip) |
| javac | 17.0.21.1 |

Для Python проверена установка `uv` с CPython 3.11.18 для Linux x86-64 GNU. У сборок CPython одной версии могут отличаться zlib и заголовки. Сборщик проверяет версию zlib и хэш набора заголовков CPython. SHA-256 Clang, LLD, `android.jar`, `r8.jar` и входных файлов находятся в манифесте. Для библиотеки сжатия DEX проверяются ABI и точные байты результата; хэш использованной системной библиотеки сохранён как справочный.

Проверены файлы из публичных архивов в таблице: заголовки CPython, его zlib, `android.jar` и R8 совпали с инструментами исходного релиза. SHA-256 этих архивов записаны в манифесте. Если `uv` выберет другую сборку Python, распакуйте закреплённый архив в отдельный каталог и вместо `--python 3.11.18` укажите путь к его `python/bin/python3.11`.

Для точного повторения этого релиза ZIP упаковывается встроенной zlib 1.4, а DEX сжимается отдельной библиотекой zlib-ng. Путь к ней задаётся через `--dex-zlib`; заменять системную zlib не требуется. JDK в проверенном окружении установлен из [jdk17-openjdk 17.0.21.1.u2-1](https://archive.archlinux.org/packages/j/jdk17-openjdk/jdk17-openjdk-17.0.21.1.u2-1-x86_64.pkg.tar.zst). Эти зависимости нужны для сохранения хэша существующего релиза.

Инструменты устанавливаются отдельно: [uv](https://docs.astral.sh/uv/getting-started/installation/), [Android NDK](https://developer.android.com/ndk/downloads), [Android SDK](https://developer.android.com/studio#command-line-tools-only). Архивы NDK, platform и command-line tools из таблицы можно распаковать рядом с установленными версиями SDK. Для `--android-jar` нужен файл `android-37.0/android.jar`, для `--r8` — `cmdline-tools/lib/r8.jar` из соответствующего архива. Содержимое JAR проверяется по хэшу, имя каталога на проверку не влияет.

Отдельную библиотеку zlib-ng можно собрать из публичного исходного архива с помощью C-компилятора и `make`:

```sh
mkdir -p /tmp/pg-build-tools
cd /tmp/pg-build-tools
curl -fL https://codeload.github.com/zlib-ng/zlib-ng/tar.gz/refs/tags/2.3.3 -o zlib-ng-2.3.3.tar.gz
echo 'f9c65aa9c852eb8255b636fd9f07ce1c406f061ec19a2e7d508b318ca0c907d1  zlib-ng-2.3.3.tar.gz' | sha256sum -c -
tar -xzf zlib-ng-2.3.3.tar.gz
cd zlib-ng-2.3.3
./configure --zlib-compat --shared
make -j4
```

В `--dex-zlib` передайте `/tmp/pg-build-tools/zlib-ng-2.3.3/libz.so.1.3.1.zlib-ng`. Проверено: самостоятельно собранная библиотека даёт точное исходное сжатие DEX. Сборка библиотеки не требует установки в системный каталог.

## Сборка

Из корня репозитория, после установки toolchain:

```sh
uv run --no-project --python 3.11.18 --with Cython==3.3.2 python -B \
  pluginguard/scripts/reproduce.py \
  --ndk /path/to/android-ndk-r29 \
  --jdk /path/to/jdk-17 \
  --android-jar /path/to/Android/Sdk/platforms/android-37.0/android.jar \
  --r8 /path/to/Android/Sdk/cmdline-tools/12.0/lib/r8.jar \
  --dex-zlib /path/to/libz.so.1.3.1.zlib-ng \
  --output /tmp/pluginguard-release
```

Каталог `--output` должен отсутствовать. При успехе он содержит только `PluginGuard.elyx` и `SHA256SUMS`. Существующие сборки не перезаписываются. Промежуточные файлы находятся в системном временном каталоге и удаляются после завершения. Для другого временного каталога задайте `TMPDIR`.

Для установленного JDK также можно использовать `JAVA_HOME`; остальные параметры поддерживают `ANDROID_NDK_HOME`, `ANDROID_JAR` и `R8_JAR`. Если заголовки CPython хранятся отдельно, укажите `--python-include /path/to/include/python3.11`.

Argus собирается с закреплённым [Full PGO-профилем](pluginguard/native/pg_accel/pgo/README.md). AST-расширение генерируется из `ast_eval.py` и `argus_ast.pxd` через Cython. DEX собирается из Java с `--release 8`, без включения Xposed-заглушек в результат. Python-модули компилируются с `optimize=1` и относительными именами файлов.

Даты в заголовках PYC, порядок ZIP-записей и их атрибуты закреплены в манифесте для этого релиза. Благодаря этому Git не обязан сохранять исходные времена файлов. Эти поля не копируются из устанавливаемого плагина во время сборки.

## Сравнение

```sh
(cd /tmp/pluginguard-release && sha256sum -c SHA256SUMS)
sha256sum /tmp/pluginguard-release/PluginGuard.elyx /path/to/downloaded/PluginGuard.elyx
cmp /tmp/pluginguard-release/PluginGuard.elyx /path/to/downloaded/PluginGuard.elyx
```

Оба SHA-256 должны совпасть с указанным выше. `cmp` при совпадении ничего не выводит и завершает работу с кодом 0. Сборщик дополнительно проверяет хэши каждого файла внутри пакета; при расхождении он сообщает имя компонента.

Локально проверены две полные сборки из чистых каталогов и две дополнительные сборки из экспортируемого публичного набора без готовых `.so`, DEX, `.pyc` и релизного `.elyx`. Пути, даты, права исходников, порядок копирования, часовые пояса и исходный `PYTHONHASHSEED` различались. Последние две сборки использовали CPython из публичного закреплённого архива и самостоятельно собранную zlib-ng. Все результаты дали 870 690 байт и указанный SHA-256; полные байты всех 42 PYC, обеих `.so` и DEX совпали с релизом.

| Компонент | SHA-256 |
|---|---|
| `libargusaccellib.so` | `0d34e935dbd92c99d793e046acecfe313a2e18c1afb04affd1856ab9c54da32e` |
| `argus_ast.so` | `e1d23cc3ca86450b106a72670d8dec04e7b2c1993d7b5769fdb9ad2f2c6306ca` |
| `bridge.dex.gz` | `bd34351bc974eadf1d75bceae0ab55f3564e6e67ea8f6eb3645c6f3dada090e0` |

`bridge.dex.gz` содержит DEX, сжатый zlib. Его расширение сохранено для совместимости с существующим релизом.

Совпадение подтверждает соответствие распространяемого пакета опубликованным входам сборки. Оценка поведения кода выполняется отдельно. Для нового релиза изменения исходников, PGO-профиля, инструментов и упаковки фиксируются вместе с новым манифестом и хэшами; манифест прежнего тега сохраняется.

## Каталог для публикации

В приватном workspace каталог исходников формируется по явному списку:

```sh
python3 -B pluginguard/scripts/export_sources.py /path/to/new/PluginGuard-source
```

Экспорт включает входы из манифеста, документацию и скрипты сборки. Готовые исполняемые файлы, обучение, корпуса, отчёты, debug-компоненты и тесты не копируются. Сборку выше можно запустить непосредственно из экспортированного каталога.
