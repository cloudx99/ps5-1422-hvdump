#!/usr/bin/env bash
# Copyright KernelKatio
# Build hvdump2.elf in /tmp (SDK path without spaces).
set -euo pipefail

SDK=/tmp/ps5sdk
HERE=/tmp/hvdump2
mkdir -p "$HERE"
cp -f "/mnt/c/Users/Next Level/AppData/Local/Temp/opencode/hvdump2/ps5_hvdump2.c" "$HERE/ps5_hvdump2.c"

"$SDK/bin/prospero-clang" -Wall -Wextra -O2 -o "$HERE/hvdump2_raw.elf" "$HERE/ps5_hvdump2.c"
"$SDK/bin/prospero-strip" -s "$HERE/hvdump2_raw.elf" -o "$HERE/hvdump2.elf"
sha256sum "$HERE/hvdump2.elf"
ls -la "$HERE/hvdump2.elf"
cp -f "$HERE/hvdump2.elf" "/mnt/c/Users/Next Level/AppData/Local/Temp/opencode/hvdump2/hvdump2.elf"
