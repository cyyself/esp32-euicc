#!/bin/sh
# ESP-IDF's menuconfig (a text UI like the Linux kernel's) for a chip folder, in the
# env.sh environment, after a `cargo build --release` there:
#   firmware/menuconfig.sh <chip>     chip: esp32s3, esp32c6, esp32c3; in a chip folder: ../menuconfig.sh
# The firmware's own options are the menu "Component config -> ESP32 eUICC".
#
# esp-idf-sys makes its sdkconfig afresh from the sdkconfig.defaults files whenever it
# configures ESP-IDF, so a change made only in its build directory would not last: the
# options you change are written into firmware/<chip>/sdkconfig.defaults (their lines
# there replaced, others added at the end), and the next `cargo build --release` uses
# them.  (CARGO_TARGET_DIR: a build in another target directory.)
set -e
FW="$(cd "$(dirname "$0")" && pwd)"
CHIP="${1:-$(basename "$PWD")}"
CHIP="${CHIP%/}"   # esp32c6/ (completed by the shell)
if [ ! -f "$FW/$CHIP/.cargo/config.toml" ]; then
    echo "usage: $0 <chip folder: esp32s3, esp32c6 or esp32c3>" >&2
    exit 2
fi
TRIPLE=$(sed -n 's/^target = "\(.*\)"/\1/p' "$FW/$CHIP/.cargo/config.toml")
T="${CARGO_TARGET_DIR:-$FW/$CHIP/target}/$TRIPLE/release"
# the build's ESP-IDF project (the newest, should esp-idf-sys have left others)
OUT=$(ls -td "$T"/build/esp-idf-sys-*/out 2>/dev/null | head -n 1)
if [ -z "$OUT" ] || [ ! -f "$OUT/build/build.ninja" ]; then
    echo "$T: no build (cargo build --release in $FW/$CHIP first, in the env.sh environment)" >&2
    exit 2
fi
cp "$OUT/sdkconfig" "$OUT/sdkconfig.before-menuconfig"
cmake --build "$OUT/build" --target menuconfig
python3 - "$OUT/sdkconfig.before-menuconfig" "$OUT/sdkconfig" "$FW/$CHIP/sdkconfig.defaults" <<'EOF'
import re
import sys

before_path, after_path, defaults_path = sys.argv[1:4]
LINE = re.compile(r'^(?:(CONFIG_\w+)=(.*)|# (CONFIG_\w+) is not set)$')
HEADER = '# set with firmware/menuconfig.sh'


def load(path):
    """the options of an sdkconfig (not the deprecated names that repeat them)"""
    values = {}
    for line in open(path):
        line = line.rstrip('\n')
        if line == '# Deprecated options for backward compatibility':
            break
        m = LINE.match(line)
        if m:
            values[m.group(1) or m.group(3)] = m.group(2) if m.group(1) else 'n'
    return values


before, after = load(before_path), load(after_path)
# what the user changed; an option that came or went with a change keeps its default
changed = {k: v for k, v in after.items() if k in before and before[k] != v}
if not changed:
    print('menuconfig: no option changed')
    sys.exit(0)
lines = open(defaults_path).read().splitlines()
done = set()
for i, line in enumerate(lines):
    m = LINE.match(line)
    key = m and (m.group(1) or m.group(3))
    if key in changed:
        lines[i] = '%s=%s' % (key, changed[key])
        done.add(key)
added = ['%s=%s' % (k, changed[k]) for k in sorted(changed) if k not in done]
if added:
    if HEADER not in lines:
        lines += ['', HEADER]
    lines += added
open(defaults_path, 'w').write('\n'.join(lines) + '\n')
for k in sorted(changed):
    print('  %s=%s   (was %s)' % (k, changed[k], before[k]))
print('written to %s: rebuild (cargo build --release && ../mkimage.sh)' % defaults_path)
EOF
