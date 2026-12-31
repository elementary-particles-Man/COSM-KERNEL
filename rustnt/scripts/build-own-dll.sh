#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIXTURES="${SCRIPT_DIR}/../crates/loader/tests/fixtures"
CC="${CC:-x86_64-w64-mingw32-gcc}"

COMMON=(
  -Os -fno-stack-protector -fno-builtin -nostdlib -shared
  -Wl,-e,DllMain
  -Wl,--subsystem,windows
  -Wl,--image-base,0x180000000
  -Wl,--enable-reloc-section
)

"${CC}" "${COMMON[@]}" -o "${FIXTURES}/kernel32.dll" "${FIXTURES}/own_kernel32.c"
"${CC}" "${COMMON[@]}" -DCOSM_DLL_VARIANT=1 \
  -o "${FIXTURES}/kernel32_alt.dll" "${FIXTURES}/own_kernel32.c"

"${CC}" "${COMMON[@]}" -o "${FIXTURES}/user32.dll" "${FIXTURES}/own_user32.c"
"${CC}" "${COMMON[@]}" -o "${FIXTURES}/gdi32.dll" "${FIXTURES}/own_gdi32.c"

"${CC}" -Os -fno-stack-protector -fno-builtin -nostdlib -nostartfiles \
  -Wl,-e,winpe_gui_entry -Wl,--subsystem,console \
  -o "${FIXTURES}/winpe_gui.exe" "${FIXTURES}/winpe_gui.c" \
  -lkernel32 -luser32 -lgdi32

"${CC}" -Os -fno-stack-protector -fno-builtin -nostdlib -nostartfiles \
  -Wl,-e,winpe_bad_import_entry -Wl,--subsystem,console \
  -o "${FIXTURES}/winpe_bad_import.exe" "${FIXTURES}/winpe_bad_import.c" \
  -ladvapi32

echo "Built kernel32.dll, kernel32_alt.dll, user32.dll, gdi32.dll, winpe_gui.exe, winpe_bad_import.exe"
