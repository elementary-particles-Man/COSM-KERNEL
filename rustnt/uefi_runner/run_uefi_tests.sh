#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS_4M.fd"
EFI_BIN="${SCRIPT_DIR}/target/x86_64-unknown-uefi/release/uefi_runner.efi"
FIXTURES="${SCRIPT_DIR}/../crates/loader/tests/fixtures"

if [[ ! -f "${OVMF_CODE}" || ! -f "${OVMF_VARS_SRC}" ]]; then
  echo "ERROR: OVMF firmware not found under /usr/share/OVMF/" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
ESP_IMG="${TMP_DIR}/esp.img"
VARS="${TMP_DIR}/OVMF_VARS.fd"
SER="${TMP_DIR}/serial.txt"
CORRUPT="${TMP_DIR}/corrupt.exe"
printf 'NOT-A-VALID-PE' > "${CORRUPT}"

TOTAL=0

run_case() {
  local name="$1" mode="$2" expect="$3" expect_sub="$4" forbid_sub="$5" disk_file="$6"
  UEFI_RUNNER_MODE="${mode}" cargo +nightly build --release \
    --manifest-path "${SCRIPT_DIR}/Cargo.toml" \
    --target x86_64-unknown-uefi --quiet
  truncate -s 128M "${ESP_IMG}"
  mkfs.vfat -F 32 "${ESP_IMG}" >/dev/null
  mmd -i "${ESP_IMG}" ::/EFI
  mmd -i "${ESP_IMG}" ::/EFI/BOOT
  mmd -i "${ESP_IMG}" ::/EFI/RustNT
  mcopy -i "${ESP_IMG}" "${EFI_BIN}" ::/EFI/BOOT/BOOTX64.EFI
  if [[ "${disk_file}" != "NONE" ]]; then
    mcopy -i "${ESP_IMG}" "${disk_file}" ::/EFI/RustNT/hello_win.exe
  fi
  cp "${OVMF_VARS_SRC}" "${VARS}"
  rm -f "${SER}"
  set +e
  timeout 15 qemu-system-x86_64 \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive if=pflash,format=raw,file="${VARS}" \
    -drive format=raw,file="${ESP_IMG}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial file:"${SER}" -display none -no-reboot -m 256M
  rc=$?
  set -e
  out="$(tr '\r\n' ' ' < "${SER}" 2>/dev/null || true)"
  printf 'uefi case=%-18s mode=%-18s expect=%s got=%s out=%s\n' "${name}" "${mode}" "${expect}" "${rc}" "${out}"
  if [[ "${rc}" -ne "${expect}" ]]; then
    echo "FAIL: uefi case=${name} expected ${expect}, got ${rc}" >&2
    exit 1
  fi
  if [[ -n "${expect_sub}" && "${out}" != *"${expect_sub}"* ]]; then
    echo "FAIL: uefi case=${name} missing expected output '${expect_sub}'" >&2
    exit 1
  fi
  if [[ -n "${forbid_sub}" && "${out}" == *"${forbid_sub}"* ]]; then
    echo "FAIL: uefi case=${name} contains forbidden output '${forbid_sub}'" >&2
    exit 1
  fi
  TOTAL=$((TOTAL + 1))
}

# Embedded PE loader modes (no disk dependency).
run_case tls_cb        tls_cb        41 "" "" NONE
run_case reloc         reloc         43 "" "" NONE
run_case iat           iat           45 "" "" NONE
run_case win_con       win_con       47 "HELLO RUSTNT WIN"  "" NONE
run_case gop_gui       gop_gui       49 "GOP LIGHT THEME FRAME PASS" "" NONE

# Real FAT32 ESP disk PE loading: must load the disk payload, not the embedded one.
run_case win_disk      win_disk      47 "HELLO RUSTNT DISK" "HELLO RUSTNT WIN" "${FIXTURES}/disk_hello.exe"
# Swapping the ESP file must change the observed result.
run_case win_disk_swap win_disk_swap 47 "HELLO RUSTNT WIN"  "HELLO RUSTNT DISK" "${FIXTURES}/hello_win.exe"
# Missing/corrupt disk payload must fail, never fall back to the embedded PE.
run_case win_disk_missing win_disk_missing 91 "DISK PE LOAD FAILED" "HELLO RUSTNT" NONE
run_case win_disk_corrupt win_disk_corrupt 125 "BAD PE HEADER" "HELLO RUSTNT" "${CORRUPT}"

echo "PASS: all ${TOTAL} UEFI->Win PE32+ cases verified under OVMF (real FAT ESP image)."
