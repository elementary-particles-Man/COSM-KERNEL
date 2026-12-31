#!/usr/bin/env bash
set -euo pipefail

RUSTNT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "=== [1/5] RustNT workspace & E2E verification (18 crates, no_std) ==="
cargo test --manifest-path "${RUSTNT_DIR}/Cargo.toml" --workspace --quiet

echo "=== [2/5] 64-bit Long Mode WinPE/PE32+ QEMU runner (8 modes) ==="
bash "${RUSTNT_DIR}/pe_runner/run_tests.sh"

echo "=== [3/5] Real UEFI (OVMF) -> Win PE32+ runner (9 cases) ==="
bash "${RUSTNT_DIR}/uefi_runner/run_uefi_tests.sh"

echo "=== [4/5] COSM-KERNEL body -> RustNT Win console + Xwin GUI stage ==="
bash "${RUSTNT_DIR}/../COSM-KERNEL/scripts/test-rustnt-win-console.sh"

echo "=== [5/5] cosm-app build/sign/install/update/distribution pipeline ==="
bash "${RUSTNT_DIR}/scripts/test-cosm-app.sh"

echo "=== Summary ==="
echo "PASS: RustNT workspace + Multiboot 64-bit + real UEFI (OVMF) + COSM-KERNEL GUI + cosm-app pipeline ready."
echo "GUI boundary: 100% Xwin (default optional light theme: B00merang-Project/Windows-10)."
