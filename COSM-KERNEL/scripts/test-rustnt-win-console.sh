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
  local name="$1" payload="$2" expect_sub="$3" forbid_sub="$4" dll="$5" gui_mode="$6"
  shift 6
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
  case "${gui_mode}" in
    ALL)
      cp "${FIXTURES}/user32.dll" "${esp}/EFI/RustNT/user32.dll"
      cp "${FIXTURES}/gdi32.dll" "${esp}/EFI/RustNT/gdi32.dll"
      ;;
    NO_USER32)
      cp "${FIXTURES}/gdi32.dll" "${esp}/EFI/RustNT/gdi32.dll"
      ;;
    CORRUPT_USER32)
      cp "${CORRUPT}" "${esp}/EFI/RustNT/user32.dll"
      cp "${FIXTURES}/gdi32.dll" "${esp}/EFI/RustNT/gdi32.dll"
      ;;
    NONE) ;;
    *)
      echo "ERROR: unknown gui_mode '${gui_mode}'" >&2
      exit 1
      ;;
  esac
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

# App PE payloads run with our own kernel32.dll (+ user32/gdi32) from the ESP.
run_case disk_hello "${FIXTURES}/disk_hello.exe" "HELLO RUSTNT DISK" "HELLO RUSTNT WIN" "${OWN_DLL}" ALL \
  "COSM-RUSTNT: OWN DLL ATTACHED" "COSM-DLL: kernel32 loaded" "COSM-DLL: user32 loaded" "COSM-DLL: gdi32 loaded"
run_case disk_swap "${FIXTURES}/hello_win.exe" "HELLO RUSTNT WIN" "HELLO RUSTNT DISK" "${OWN_DLL}" ALL \
  "COSM-DLL: kernel32 loaded"
run_case missing NONE "WIN_CONSOLE_FAIL OpenFile" "WIN_CONSOLE_PASS" "${OWN_DLL}" ALL \
  "COSM-DLL: kernel32 loaded"
run_case corrupt "${CORRUPT}" "WIN_CONSOLE_FAIL BadPeHeader" "WIN_CONSOLE_PASS" "${OWN_DLL}" ALL \
  "COSM-DLL: kernel32 loaded"
run_case winpe_cui "${FIXTURES}/winpe_cui.exe" "WIN_CONSOLE_PASS ret=42" "WIN_CONSOLE_FAIL" "${OWN_DLL}" ALL \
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
run_case winpe_unknown "${FIXTURES}/winpe_unknown.exe" "WIN_CONSOLE_FAIL UnresolvedImport" "WIN_CONSOLE_PASS" "${OWN_DLL}" ALL \
  "COSM-DLL: kernel32 loaded"

# Own-DLL lifecycle: swap changes banner; missing/corrupt DLL is rejected.
run_case dll_swap "${FIXTURES}/disk_hello.exe" "HELLO RUSTNT DISK" "COSM-DLL: kernel32 loaded" "${ALT_DLL}" ALL \
  "COSM-DLL: kernel32 alt loaded" "COSM-RUSTNT: OWN DLL ATTACHED"
run_case missing_dll "${FIXTURES}/disk_hello.exe" "WIN_CONSOLE_FAIL DllOpen" "COSM-DLL:" "NONE" NONE
run_case corrupt_dll "${FIXTURES}/disk_hello.exe" "WIN_CONSOLE_FAIL DllBadPeHeader" "COSM-DLL:" "${CORRUPT}" NONE

# Win32 GUI via own user32.dll/gdi32.dll and host Xwin logical-frame adapter.
run_case winpe_gui "${FIXTURES}/winpe_gui.exe" "WIN_CONSOLE_PASS ret=42" "WIN_CONSOLE_FAIL" "${OWN_DLL}" ALL \
  "COSM-DLL: user32 loaded" \
  "COSM-DLL: gdi32 loaded" \
  "WINPE GUI START" \
  "hwnd=1" \
  "show_prev=0" \
  "visible=1" \
  "client=64x48 got=1" \
  "invalidated=1" \
  "paint_begin=1 hdc=0x1" \
  "paint_filled=1" \
  "paint_text=1" \
  "brush_deleted=1" \
  "paint_end=1" \
  "timer=7" \
  "post=1" \
  "send=0x1111" \
  "timer_kill=1" \
  "visible_before_destroy=1" \
  "destroyed=1" \
  "visible_after_destroy=0" \
  "WINPE GUI OK" \
  "COSM-XWIN: SURFACE_CREATE id=1 rect=10,20 64x48 class=CosmWindow title=WinPE GUI" \
  "COSM-XWIN: WINDOW_SHOW hwnd=1 cmd=5 visible=1" \
  "COSM-XWIN: MSG_POST hwnd=1 msg=0xf wp=0x0 lp=0x0" \
  "COSM-XWIN: PAINT_BEGIN hwnd=1 hdc=1" \
  "COSM-XWIN: FRAME_COMMIT commit=1 surface=1 gen=1 size=64x48 pixels=12288 fill=0x00e8eef5 rect=8,8,56,40 checksum=0x" \
  "COSM-XWIN: DRAW_TEXT x=12 y=20 color=0x00e8eef5 text=COSM XWIN" \
  "COSM-XWIN: FRAME_PRESENTED commit=1 surface=1 count=1" \
  "COSM-XWIN: TIMER_SET hwnd=1 id=7 elapse=250" \
  "COSM-XWIN: MSG_POST hwnd=1 msg=0x401 wp=0x1234 lp=0x5678" \
  "COSM-XWIN: MSG_SEND hwnd=1 msg=0x402 wp=0xaaaa lp=0xbbbb" \
  "COSM-XWIN: TIMER_KILL hwnd=1 id=7" \
  "COSM-XWIN: SURFACE_DESTROY id=1" \
  "COSM-XWIN: WINDOW_DESTROY hwnd=1" \
  "COSM-XWIN: SUMMARY surfaces_created=1 frames_presented=1"
run_case missing_user32 "${FIXTURES}/winpe_gui.exe" "WIN_CONSOLE_FAIL UnresolvedImport" "WIN_CONSOLE_PASS" "${OWN_DLL}" NO_USER32
run_case corrupt_user32 "${FIXTURES}/winpe_gui.exe" "WIN_CONSOLE_FAIL DllBadPeHeader" "WIN_CONSOLE_PASS" "${OWN_DLL}" CORRUPT_USER32

# Signed cosm-app/1 package verification inside COSM-KERNEL.
COSM_APP_DIR="${REPO_ROOT}/rustnt/tools/cosm-app"
COSM_APP_BIN="${COSM_APP_DIR}/target/debug/cosm-app"
(cd "${COSM_APP_DIR}" && cargo build --quiet)
KEYS_DIR="${TMP_DIR}/keys"
PKG_DIR="${TMP_DIR}/pkg-gui"
"${COSM_APP_BIN}" keygen --out-dir "${KEYS_DIR}" >/dev/null
"${COSM_APP_BIN}" pack "${FIXTURES}/winpe_gui.exe" \
  --name winpe-gui --version 1.0.0 --entry hello_win.exe \
  --out "${PKG_DIR}" --key "${KEYS_DIR}/signing.key" >/dev/null

run_signed_case() {
  local name="$1" mode="$2" expect_sub="$3" forbid_sub="$4"
  shift 4
  local extra=("$@")
  local esp="${TMP_DIR}/esp-${name}"
  local vars="${TMP_DIR}/vars-${name}.fd"
  local ser="${TMP_DIR}/serial-${name}.txt"
  mkdir -p "${esp}/EFI/BOOT" "${esp}/EFI/RustNT"
  cp "${EFI_BIN}" "${esp}/EFI/BOOT/BOOTX64.EFI"
  cp "${OWN_DLL}" "${esp}/EFI/RustNT/kernel32.dll"
  cp "${FIXTURES}/user32.dll" "${esp}/EFI/RustNT/user32.dll"
  cp "${FIXTURES}/gdi32.dll" "${esp}/EFI/RustNT/gdi32.dll"
  cp "${PKG_DIR}/hello_win.exe" "${esp}/EFI/RustNT/hello_win.exe"
  cp "${PKG_DIR}/manifest.json" "${esp}/EFI/RustNT/manifest.json"
  cp "${PKG_DIR}/signature.ed25519" "${esp}/EFI/RustNT/signature.ed25519"
  cp "${KEYS_DIR}/verify.key" "${esp}/EFI/RustNT/verify.key"
  case "${mode}" in
    OK) ;;
    TAMPER_PE)
      python3 -c 'p="'"${esp}/EFI/RustNT/hello_win.exe"'"; b=bytearray(open(p,"rb").read()); b[-1]^=1; open(p,"wb").write(b)'
      ;;
    TAMPER_SIG)
      python3 -c 'p="'"${esp}/EFI/RustNT/signature.ed25519"'"; s=open(p).read().strip(); c="0" if s[0]!="0" else "1"; open(p,"w").write(c+s[1:]+"\n")'
      ;;
    MISSING_SIG)
      rm -f "${esp}/EFI/RustNT/signature.ed25519"
      ;;
    *)
      echo "ERROR: unknown signed mode '${mode}'" >&2
      exit 1
      ;;
  esac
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

run_signed_case signed_ok OK "WIN_CONSOLE_PASS ret=42" "WIN_CONSOLE_FAIL" "COSM-RUSTNT: PKG VERIFIED"
run_signed_case signed_tampered_pe TAMPER_PE "WIN_CONSOLE_FAIL PkgHashMismatch" "WIN_CONSOLE_PASS"
run_signed_case signed_bad_sig TAMPER_SIG "WIN_CONSOLE_FAIL PkgBadSignature" "WIN_CONSOLE_PASS"
run_signed_case signed_missing_sig MISSING_SIG "WIN_CONSOLE_FAIL PkgFileMissing" "WIN_CONSOLE_PASS"

echo "PASS: ${PASS_COUNT} COSM-KERNEL RustNT Win console cases verified."
