#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FIXTURES="${REPO_ROOT}/rustnt/crates/loader/tests/fixtures"
TOOL_DIR="${REPO_ROOT}/rustnt/tools/cosm-app"

echo "=== Building cosm-app ==="
(cd "${TOOL_DIR}" && cargo build --release --quiet)
BIN="${TOOL_DIR}/target/release/cosm-app"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
PASS=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1" >&2; exit 1; }
expect_ok() {
  local name="$1"; shift
  local out
  if ! out="$("$@" 2>&1)"; then
    fail "${name}: expected success, got: ${out}"
  fi
  printf '%s\n' "${out}"
}
expect_fail() {
  local name="$1" needle="$2"; shift 2
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  if [[ ${rc} -eq 0 ]]; then
    fail "${name}: expected failure, got success: ${out}"
  fi
  if [[ "${out}" != *"${needle}"* ]]; then
    fail "${name}: failure missing '${needle}': ${out}"
  fi
  pass "${name} (${needle})"
}

# ---- keys -------------------------------------------------------------------
expect_ok "keygen" "${BIN}" keygen --out-dir "${TMP_DIR}/keys" | grep -q "KEYGEN_OK"
expect_fail "keygen no overwrite" "already exist" \
  "${BIN}" keygen --out-dir "${TMP_DIR}/keys"
expect_ok "keygen force" "${BIN}" keygen --out-dir "${TMP_DIR}/keys" --force >/dev/null
expect_ok "keygen second key" "${BIN}" keygen --out-dir "${TMP_DIR}/keys2" >/dev/null
pass "keygen creates ed25519 key pair (overwrite guarded, --force allowed)"

# ---- pack / verify ----------------------------------------------------------
expect_ok "pack CUI v1.0.0" "${BIN}" pack "${FIXTURES}/winpe_cui.exe" \
  --name winpe-cui --version 1.0.0 --entry winpe_cui.exe \
  --out "${TMP_DIR}/pkg-cui-1.0.0" --key "${TMP_DIR}/keys/signing.key" \
  | grep -q "PACKED name=winpe-cui version=1.0.0"
expect_ok "verify CUI" "${BIN}" verify "${TMP_DIR}/pkg-cui-1.0.0" \
  --pubkey "${TMP_DIR}/keys/verify.key" \
  | grep -q "VERIFY_OK name=winpe-cui version=1.0.0 entry=winpe_cui.exe .* imports=KERNEL32.dll"
pass "pack/verify clean-room CUI package (imports=KERNEL32.dll)"

expect_ok "pack GUI v1.1.0" "${BIN}" pack "${FIXTURES}/winpe_gui.exe" \
  --name winpe-gui --version 1.1.0 --entry winpe_gui.exe \
  --out "${TMP_DIR}/pkg-gui-1.1.0" --key "${TMP_DIR}/keys/signing.key" \
  | grep -q "PACKED name=winpe-gui version=1.1.0"
expect_ok "verify GUI" "${BIN}" verify "${TMP_DIR}/pkg-gui-1.1.0" \
  --pubkey "${TMP_DIR}/keys/verify.key" \
  | grep -q "imports=GDI32.dll,KERNEL32.dll,USER32.dll"
pass "pack/verify clean-room GUI package (imports=GDI32,KERNEL32,USER32)"

# ---- import policy ----------------------------------------------------------
expect_fail "pack rejects ADVAPI32 import" "disallowed import DLL 'ADVAPI32.dll'" \
  "${BIN}" pack "${FIXTURES}/winpe_bad_import.exe" \
  --name bad-import --version 1.0.0 --entry bad.exe \
  --out "${TMP_DIR}/pkg-bad" --key "${TMP_DIR}/keys/signing.key"
expect_fail "pack rejects non-PE" "not a PE image" \
  "${BIN}" pack "${TMP_DIR}/keys/verify.key" \
  --name bad-pe --version 1.0.0 --entry bad.exe \
  --out "${TMP_DIR}/pkg-bad2" --key "${TMP_DIR}/keys/signing.key"
pass "import policy rejects Microsoft system DLLs and non-PE payloads"

# ---- tamper / wrong key -----------------------------------------------------
cp -r "${TMP_DIR}/pkg-cui-1.0.0" "${TMP_DIR}/tamper-payload"
printf '\x00' >> "${TMP_DIR}/tamper-payload/winpe_cui.exe"
expect_fail "tampered payload rejected" "payload sha256 mismatch" \
  "${BIN}" verify "${TMP_DIR}/tamper-payload" --pubkey "${TMP_DIR}/keys/verify.key"

cp -r "${TMP_DIR}/pkg-cui-1.0.0" "${TMP_DIR}/tamper-manifest"
python3 - "${TMP_DIR}/tamper-manifest/manifest.json" <<'EOF'
import sys
p = sys.argv[1]
s = open(p).read().replace('"version": "1.0.0"', '"version": "9.9.9"')
open(p, 'w').write(s)
EOF
expect_fail "tampered manifest rejected" "signature verification failed" \
  "${BIN}" verify "${TMP_DIR}/tamper-manifest" --pubkey "${TMP_DIR}/keys/verify.key"

cp -r "${TMP_DIR}/pkg-cui-1.0.0" "${TMP_DIR}/tamper-sig"
python3 - "${TMP_DIR}/tamper-sig/signature.ed25519" <<'EOF'
import sys
p = sys.argv[1]
s = open(p).read().strip()
b = bytearray.fromhex(s)
b[0] ^= 0xFF
open(p, 'w').write(b.hex() + "\n")
EOF
expect_fail "tampered signature rejected" "signature verification failed" \
  "${BIN}" verify "${TMP_DIR}/tamper-sig" --pubkey "${TMP_DIR}/keys/verify.key"

expect_fail "wrong public key rejected" "signature verification failed" \
  "${BIN}" verify "${TMP_DIR}/pkg-cui-1.0.0" --pubkey "${TMP_DIR}/keys2/verify.key"
pass "tamper and wrong-key negative cases rejected"

# ---- install / update / downgrade guard / rollback -------------------------
expect_ok "install 1.0.0" "${BIN}" install "${TMP_DIR}/pkg-cui-1.0.0" \
  --pubkey "${TMP_DIR}/keys/verify.key" --root "${TMP_DIR}/root" \
  | grep -q "INSTALLED name=winpe-cui version=1.0.0"
[[ "$(cat "${TMP_DIR}/root/apps/winpe-cui/current")" == "1.0.0" ]] || fail "current not 1.0.0"
[[ -f "${TMP_DIR}/root/apps/winpe-cui/1.0.0/winpe_cui.exe" ]] || fail "entry missing after install"
cmp -s "${FIXTURES}/winpe_cui.exe" "${TMP_DIR}/root/apps/winpe-cui/1.0.0/winpe_cui.exe" \
  || fail "installed payload differs"
pass "install writes verified payload + manifest + signature and sets current"

expect_fail "duplicate install rejected" "already installed" \
  "${BIN}" install "${TMP_DIR}/pkg-cui-1.0.0" \
  --pubkey "${TMP_DIR}/keys/verify.key" --root "${TMP_DIR}/root"

expect_fail "install tampered package rejected" "payload sha256 mismatch" \
  "${BIN}" install "${TMP_DIR}/tamper-payload" \
  --pubkey "${TMP_DIR}/keys/verify.key" --root "${TMP_DIR}/root"

# v1.1.0 of same app name to test update + rollback.
expect_ok "pack CUI v1.1.0" "${BIN}" pack "${FIXTURES}/winpe_gui.exe" \
  --name winpe-cui --version 1.1.0 --entry winpe_cui.exe \
  --out "${TMP_DIR}/pkg-cui-1.1.0" --key "${TMP_DIR}/keys/signing.key" \
  | grep -q "PACKED name=winpe-cui version=1.1.0"
expect_ok "update to 1.1.0" "${BIN}" update "${TMP_DIR}/pkg-cui-1.1.0" \
  --pubkey "${TMP_DIR}/keys/verify.key" --root "${TMP_DIR}/root" \
  | grep -q "UPDATED name=winpe-cui from=1.0.0 to=1.1.0"
[[ "$(cat "${TMP_DIR}/root/apps/winpe-cui/current")" == "1.1.0" ]] || fail "current not 1.1.0"
cmp -s "${FIXTURES}/winpe_gui.exe" "${TMP_DIR}/root/apps/winpe-cui/1.1.0/winpe_cui.exe" \
  || fail "updated payload differs"
pass "update installs newer version and advances current"

expect_fail "downgrade via update rejected" "is not newer than installed 1.1.0" \
  "${BIN}" update "${TMP_DIR}/pkg-cui-1.0.0" \
  --pubkey "${TMP_DIR}/keys/verify.key" --root "${TMP_DIR}/root"
[[ "$(cat "${TMP_DIR}/root/apps/winpe-cui/current")" == "1.1.0" ]] || fail "downgrade changed current"

expect_ok "rollback to 1.0.0" "${BIN}" rollback winpe-cui --root "${TMP_DIR}/root" \
  | grep -q "ROLLED_BACK name=winpe-cui from=1.1.0 to=1.0.0"
[[ "$(cat "${TMP_DIR}/root/apps/winpe-cui/current")" == "1.0.0" ]] || fail "current not 1.0.0 after rollback"
expect_fail "rollback with no earlier version rejected" "no earlier version available" \
  "${BIN}" rollback winpe-cui --root "${TMP_DIR}/root"
pass "downgrade guard rejects old update; explicit rollback restores previous version"

# ---- publish / fetch / list distribution repo ------------------------------
REPO="${TMP_DIR}/repo"
expect_ok "publish 1.0.0" "${BIN}" publish "${TMP_DIR}/pkg-cui-1.0.0" \
  --pubkey "${TMP_DIR}/keys/verify.key" --repo "${REPO}" \
  | grep -q "PUBLISHED name=winpe-cui version=1.0.0"
expect_ok "publish 1.1.0" "${BIN}" publish "${TMP_DIR}/pkg-cui-1.1.0" \
  --pubkey "${TMP_DIR}/keys/verify.key" --repo "${REPO}" \
  | grep -q "PUBLISHED name=winpe-cui version=1.1.0"
expect_ok "publish GUI 1.1.0" "${BIN}" publish "${TMP_DIR}/pkg-gui-1.1.0" \
  --pubkey "${TMP_DIR}/keys/verify.key" --repo "${REPO}" \
  | grep -q "PUBLISHED name=winpe-gui version=1.1.0"
expect_fail "publish tampered rejected" "payload sha256 mismatch" \
  "${BIN}" publish "${TMP_DIR}/tamper-payload" \
  --pubkey "${TMP_DIR}/keys/verify.key" --repo "${REPO}"

LIST="$("${BIN}" list --repo "${REPO}")"
for needle in "winpe-cui 1.0.0" "winpe-cui 1.1.0" "winpe-gui 1.1.0"; do
  [[ "${LIST}" == *"${needle}"* ]] || fail "list missing '${needle}': ${LIST}"
done
pass "publish indexes signed packages; list reports all versions"

expect_ok "fetch 1.0.0" "${BIN}" fetch winpe-cui --version 1.0.0 \
  --repo "${REPO}" --out "${TMP_DIR}/fetched" \
  | grep -q "FETCHED name=winpe-cui version=1.0.0"
expect_ok "verify fetched" "${BIN}" verify "${TMP_DIR}/fetched" \
  --pubkey "${TMP_DIR}/keys/verify.key" \
  | grep -q "VERIFY_OK name=winpe-cui version=1.0.0"
expect_fail "fetch missing version rejected" "not found in repo" \
  "${BIN}" fetch winpe-cui --version 3.0.0 --repo "${REPO}" --out "${TMP_DIR}/fetched-missing"

expect_ok "install fetched into fresh root" "${BIN}" install "${TMP_DIR}/fetched" \
  --pubkey "${TMP_DIR}/keys/verify.key" --root "${TMP_DIR}/root2" \
  | grep -q "INSTALLED name=winpe-cui version=1.0.0"
cmp -s "${FIXTURES}/winpe_cui.exe" "${TMP_DIR}/root2/apps/winpe-cui/1.0.0/winpe_cui.exe" \
  || fail "fetched/installed payload differs"
pass "fetch -> verify -> install from local distribution repo succeeds"

# ---- index tamper -----------------------------------------------------------
cp -r "${REPO}" "${TMP_DIR}/repo-bad"
python3 - "${TMP_DIR}/repo-bad/packages/winpe-cui/1.0.0/winpe_cui.exe" <<'EOF'
import sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
b[-1] ^= 0x01
open(p, 'wb').write(b)
EOF
"${BIN}" fetch winpe-cui --version 1.0.0 --repo "${TMP_DIR}/repo-bad" \
  --out "${TMP_DIR}/fetched-bad" >/dev/null
expect_fail "fetched corrupted payload rejected" "payload sha256 mismatch" \
  "${BIN}" verify "${TMP_DIR}/fetched-bad" --pubkey "${TMP_DIR}/keys/verify.key"
pass "corrupted repository payload fails verification"

echo "PASS: ${PASS} cosm-app pipeline checks verified."
