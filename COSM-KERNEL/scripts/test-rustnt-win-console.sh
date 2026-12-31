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
  local name="$1" payload="$2" expect_sub="$3" forbid_sub="$4" dll="$5"
  shift 5
  local extra=("$@")
  local esp="${TMP_DIR}/esp-${name}"
  local vars="${TMP_DIR}/vars-${name}.fd"
  local ser="${TMP_DIR}/serial-${name}.txt"
  mkdir -p "${esp}/EFI/BOOT" "${esp}/EFI/RustNT"
  cp "${EFI_BIN}" "${esp}/EFI/BOOT/BOOTX64.EFI"
  if [[ "${payload}" != "NONE" ]]; then
    cp "${payload}" "${esp}/EFI/RustNT/hello_win.exe"
  fi
  if [[ "${dll}" != "NONE" ]]; then
    cp "${dll}" "${esp}/EFI/RustNT/kernel32.dll"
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
  local extra_sub
  for extra_sub in "${extra[@]}"; do
    if [[ "${out}" != *"${extra_sub}"* ]]; then
      echo "FAIL: ${name} missing extra marker '${extra_sub}'" >&2
      echo "serial: ${out}" >&2
      exit 1
    fi
  done
  echo "PASS: ${name} (${expect_sub})"
  PASS_COUNT=$((PASS_COUNT + 1))
}

OWN_DLL="${FIXTURES}/kernel32.dll"
ALT_DLL="${FIXTURES}/kernel32_alt.dll"

# App PE payloads run with our own kernel32.dll loaded from the ESP.
run_case disk_hello "${FIXTURES}/disk_hello.exe" "HELLO RUSTNT DISK" "HELLO RUSTNT WIN" "${OWN_DLL}" \
  "COSM-RUSTNT: OWN DLL ATTACHED" "COSM-DLL: kernel32 loaded"
run_case disk_swap "${FIXTURES}/hello_win.exe" "HELLO RUSTNT WIN" "HELLO RUSTNT DISK" "${OWN_DLL}" \
  "COSM-DLL: kernel32 loaded"
run_case missing NONE "WIN_CONSOLE_FAIL OpenFile" "WIN_CONSOLE_PASS" "${OWN_DLL}" \
  "COSM-DLL: kernel32 loaded"
run_case corrupt "${CORRUPT}" "WIN_CONSOLE_FAIL BadPeHeader" "WIN_CONSOLE_PASS" "${OWN_DLL}" \
  "COSM-DLL: kernel32 loaded"
run_case winpe_cui "${FIXTURES}/winpe_cui.exe" "WIN_CONSOLE_PASS ret=42" "WIN_CONSOLE_FAIL" "${OWN_DLL}" \
  "COSM-DLL: kernel32 loaded" \
  "WINPE CUI START" \
  "cmdline=winpe_cui.exe --cosm" \
  "env.COSM=sovereign" \
  "env.RUSTNT=winpe" \
  "env.MISSING.len=0 err=203" \
  "last_error=77" \
  "pid=4 tid=1 filetype=2" \
  "tick_delta=250" \
  "heap_sum=94 free=1" \
  "vm_sum=255 free=1" \
  "kernel32=0x" \
  "proc.WriteFile=0x" \
  "nonnull=1" \
  "proc.missing=0x0 err=127" \
  "cmdline_match=1" \
  "WINPE CUI OK"
run_case winpe_unknown "${FIXTURES}/winpe_unknown.exe" "WIN_CONSOLE_FAIL UnresolvedImport" "WIN_CONSOLE_PASS" "${OWN_DLL}" \
  "COSM-DLL: kernel32 loaded"

# Own-DLL lifecycle: swap changes banner; missing/corrupt DLL is rejected.
run_case dll_swap "${FIXTURES}/disk_hello.exe" "HELLO RUSTNT DISK" "COSM-DLL: kernel32 loaded" "${ALT_DLL}" \
  "COSM-DLL: kernel32 alt loaded" "COSM-RUSTNT: OWN DLL ATTACHED"
run_case missing_dll "${FIXTURES}/disk_hello.exe" "WIN_CONSOLE_FAIL DllOpen" "COSM-DLL:" "NONE"
run_case corrupt_dll "${FIXTURES}/disk_hello.exe" "WIN_CONSOLE_FAIL DllBadPeHeader" "COSM-DLL:" "${CORRUPT}"

echo "PASS: ${PASS_COUNT} COSM-KERNEL RustNT Win console cases verified."
