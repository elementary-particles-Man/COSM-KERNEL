#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS_4M.fd"
EFI_BIN="${KERNEL_DIR}/target/x86_64-unknown-uefi/debug/cosm-kernel.efi"

if [[ ! -f "${OVMF_CODE}" || ! -f "${OVMF_VARS_SRC}" ]]; then
  echo "ERROR: OVMF firmware not found under /usr/share/OVMF/" >&2
  exit 1
fi

echo "=== Building COSM-KERNEL with cpl3-probe ==="
(cd "${KERNEL_DIR}" && cargo build --features cpl3-probe --quiet)

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
ESP="${TMP_DIR}/esp"
VARS="${TMP_DIR}/vars.fd"
SER="${TMP_DIR}/serial.txt"
mkdir -p "${ESP}/EFI/BOOT"
cp "${EFI_BIN}" "${ESP}/EFI/BOOT/BOOTX64.EFI"
cp "${OVMF_VARS_SRC}" "${VARS}"

timeout 12 qemu-system-x86_64 \
  -machine q35 -m 512M -vga std \
  -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
  -drive if=pflash,format=raw,file="${VARS}" \
  -drive format=raw,file=fat:rw:"${ESP}" \
  -net none -display none -serial file:"${SER}" -no-reboot >/dev/null 2>&1 || true

OUT="$(tr '\r\n' '  ' < "${SER}" 2>/dev/null || true)"
for marker in \
  "COSM-CPL3: PROBE START" \
  "COSM-CPL3: DOMAIN1 SYSCALL_REPLY status=0 epoch=0xcafebabe12345678 faults=1" \
  "COSM-CPL3: DOMAIN1 RECOVERED old_epoch=7 new_epoch=8" \
  "COSM-CPL3: STALE_EPOCH_REJECTED status=-1073741790" \
  "COSM-CPL3: DOMAIN2 SYSCALL_REPLY status=0 epoch=0xcafebabe12345678 faults=2" \
  "COSM-CPL3: PROBE PASS syscall_ok=1 fault_contained=1 recovered=1 stale_rejected=1 domain2_ok=1 kernel_alive=1" \
  "COSM-KERNEL: OS Tick Active. Entering Async Executor loop."
do
  if [[ "${OUT}" != *"${marker}"* ]]; then
    echo "FAIL: missing marker '${marker}'" >&2
    echo "serial: ${OUT}" >&2
    exit 1
  fi
  echo "PASS: ${marker}"
done
echo "PASS: CPL3 SYSCALL/SYSRET + TUFF-Call + #PF containment + kernel continuation verified."
