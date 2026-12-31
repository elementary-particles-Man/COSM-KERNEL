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

echo "Built ${FIXTURES}/kernel32.dll and kernel32_alt.dll"
