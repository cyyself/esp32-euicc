#!/bin/sh
# ESP-IDF's menuconfig (a text UI like the Linux kernel's) for a chip folder, in the
# env.sh environment, after a `cargo build --release` there:
#   firmware/esp32/menuconfig.sh <chip>     chip: esp32s3, esp32c6, esp32c3; in a chip folder: ../menuconfig.sh
# The firmware's own options are the top-level menu "ESP32 eUICC".
#
# esp-idf-sys makes its sdkconfig afresh from the sdkconfig.defaults files whenever it
# configures ESP-IDF, so a change made only in its build directory would not last: the
# options you change are written into firmware/esp32/<chip>/sdkconfig.defaults (their lines
# there replaced, others added at the end), and the next `cargo build --release` uses
# them.  What changed is found by ESP-IDF's minimal configuration (save-defconfig:
# the options not at their Kconfig default) before and after, so an option that only
# became visible during the session (the Wi-Fi trace after choosing the large-app
# layout) is kept too.  (CARGO_TARGET_DIR: a build in another target directory.)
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
OUT=$(ls -td "$T"/build/esp-idf-sys-*/out "$T"/build/esp-idf-sys/*/out 2>/dev/null | head -n 1)
if [ -z "$OUT" ] || [ ! -f "$OUT/build/build.ninja" ]; then
    echo "$T: no build (cargo build --release in $FW/$CHIP first, in the env.sh environment)" >&2
    exit 2
fi
# the minimal configuration of sdkconfig $1 into $2: the build's save-defconfig command
# (kconfgen) on those files, run as it is (through ninja it would configure the project
# again for the changed sdkconfig, which only esp-idf-sys's environment can)
SAVE=$(awk '/^build CMakeFiles\/save-defconfig /{f=1;next} f&&/^  COMMAND = /{sub(/^  COMMAND = /,""); print; exit}' \
    "$OUT/build/build.ninja")
minimal() {
    cmd=$(printf '%s' "$SAVE" | sed -e "s#--config $OUT/sdkconfig #--config $1 #" \
        -e "s#savedefconfig $OUT/sdkconfig.defaults#savedefconfig $2#")
    case "$cmd" in
        *"savedefconfig $2"*) ;;
        *) echo "$OUT/build/build.ninja: no save-defconfig command as expected" >&2; exit 1 ;;
    esac
    sh -c "$cmd" > "$2.log" 2>&1 || { cat "$2.log" >&2; exit 1; }
}
cp "$OUT/sdkconfig" "$OUT/sdkconfig.before-menuconfig"
cmake --build "$OUT/build" --target menuconfig
minimal "$OUT/sdkconfig.before-menuconfig" "$OUT/sdkconfig.minimal-before"
minimal "$OUT/sdkconfig" "$OUT/sdkconfig.minimal-after"
python3 - "$OUT/sdkconfig.minimal-before" "$OUT/sdkconfig.minimal-after" "$OUT/sdkconfig" \
    "$FW/$CHIP/sdkconfig.defaults" <<'EOF'
import re
import sys

min_before_path, min_after_path, after_path, defaults_path = sys.argv[1:5]
LINE = re.compile(r'^(?:(CONFIG_\w+)=(.*)|# (CONFIG_\w+) is not set)$')
HEADER = '# set with firmware/esp32/menuconfig.sh'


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


min_before, min_after, after = load(min_before_path), load(min_after_path), load(after_path)
# what the user changed: an option whose place in the minimal configuration changed (set
# away from its default, or back to it), if it is still visible; an option that came or
# went with another change, left at its default, is in neither
changed = {k: after[k] for k in set(min_before) | set(min_after)
           if min_before.get(k) != min_after.get(k) and k in after}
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
    print('  %s=%s' % (k, changed[k]))
print('written to %s: rebuild (cargo build --release && ../mkimage.sh)' % defaults_path)
EOF
