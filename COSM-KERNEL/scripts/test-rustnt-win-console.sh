#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${KERNEL_DIR}/.." && pwd)"
FIXTURES="${REPO_ROOT}/rustnt/crates/loader/tests/fixtures"
OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS_4M.fd"
EFI_BIN="${KERNEL_DIR}/target/x86_64-unknown-uefi/debug/cosm-kernel.efi"

if [[ ! -f "${OVMF_CODE}" || ! -f "${OVMF_VARS_SRC}" ]]; then
  echo "ERROR: OVMF firmware not found under /usr/share/OVMF/" >&2
  exit 1
fi

echo "=== Building COSM-KERNEL with rustnt-win-console ==="
(cd "${KERNEL_DIR}" && cargo build --features rustnt-win-console --quiet)

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
CORRUPT="${TMP_DIR}/corrupt.exe"
printf 'NOT-A-VALID-PE' > "${CORRUPT}"

PASS_COUNT=0
run_case() {
  local name="$1" payload="$2" expect_sub="$3" forbid_sub="$4"
  local esp="${TMP_DIR}/esp-${name}"
  local vars="${TMP_DIR}/vars-${name}.fd"
  local ser="${TMP_DIR}/serial-${name}.txt"
  mkdir -p "${esp}/EFI/BOOT" "${esp}/EFI/RustNT"
  cp "${EFI_BIN}" "${esp}/EFI/BOOT/BOOTX64.EFI"
  if [[ "${payload}" != "NONE" ]]; then
    cp "${payload}" "${esp}/EFI/RustNT/hello_win.exe"
  fi
  cp "${OVMF_VARS_SRC}" "${vars}"
  timeout 12 qemu-system-x86_64 \
    -machine q35 -m 512M -vga std \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive if=pflash,format=raw,file="${vars}" \
    -drive format=raw,file=fat:rw:"${esp}" \
    -net none -display none -serial file:"${ser}" -no-reboot >/dev/null 2>&1 || true
  local out
  out="$(tr '\r\n' '  ' < "${ser}" 2>/dev/null || true)"
  if [[ "${out}" != *"${expect_sub}"* ]]; then
    echo "FAIL: ${name} missing expected '${expect_sub}'" >&2
    echo "serial: ${out}" >&2
    exit 1
  fi
  if [[ -n "${forbid_sub}" && "${out}" == *"${forbid_sub}"* ]]; then
    echo "FAIL: ${name} contains forbidden '${forbid_sub}'" >&2
    exit 1
  fi
  echo "PASS: ${name} (${expect_sub})"
  PASS_COUNT=$((PASS_COUNT + 1))
}

# Real disk PE payload prints the disk-specific message and returns 42.
run_case disk_hello "${FIXTURES}/disk_hello.exe" "HELLO RUSTNT DISK" "HELLO RUSTNT WIN"
run_case disk_swap "${FIXTURES}/hello_win.exe" "HELLO RUSTNT WIN" "HELLO RUSTNT DISK"
run_case missing NONE "WIN_CONSOLE_FAIL OpenFile" "WIN_CONSOLE_PASS"
run_case corrupt "${CORRUPT}" "WIN_CONSOLE_FAIL BadPeHeader" "WIN_CONSOLE_PASS"

echo "PASS: ${PASS_COUNT} COSM-KERNEL RustNT Win console cases verified."
