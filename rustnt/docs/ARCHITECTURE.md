# RustNT Architecture — UEFI → RustNT → Win Environment

## 1. Boot chain (no Microsoft in the loop)

```
OVMF (open-source EDK2)  ->  BOOTX64.EFI (rustnt/uefi_runner, Rust, no_std)
  ->  PE32+ loader (relocations / IAT / TLS callbacks, clean-room kernel32 stubs)
  ->  Win console environment (hello_win.exe, WriteFile -> serial)
  ->  Win32 / Xwin GUI (rustnt/crates/win32, rustnt/crates/xwin_bridge)
```

- No Windows binaries, no MSVC, no Microsoft loader, no WinPE licensing
  surface. The PE payload is loaded by RustNT's own loader; only the
  ABI-compatible `kernel32.dll` surface (SetLastError / GetLastError /
  GetStdHandle / WriteFile / ExitProcess) is provided as stubs.
- ESP payload loading: `uefi_runner` `win_disk` mode reads
  `EFI\RustNT\hello_win.exe` via the UEFI SimpleFileSystem protocol
  (OpenVolume@+0x08, File.Open@+0x08 with the UEFI argument order
  `(This, NewHandle, FileName, OpenMode, Attributes)`, Read@+0x20,
  GetInfo@+0x40). There is **no embedded fallback** in disk modes:
  missing or corrupt payloads fail (exit 91 / 125). The 9-case OVMF
  suite boots a real FAT32 ESP image built with `mkfs.vfat` + `mmd`/`mcopy`,
  including swap-changes-output and missing/corrupt rejection.
- Shared loader: `rustnt/crates/pe_runtime` is the no_std clean-room PE32+
  runtime used by both `uefi_runner` and COSM-KERNEL (mapping, relocations,
  IAT binding, TLS callbacks).
- COSM-KERNEL integration: with feature `rustnt-win-console`, the kernel body
  loads our own `\EFI\RustNT\kernel32.dll` and `\EFI\RustNT\hello_win.exe`
  through UEFI SimpleFileSystem, runs them via `pe-runtime`, captures
  `ExitProcess` back into the kernel context, and continues into the canonical
  kernel runtime. When any of `manifest.json`, `signature.ed25519`, or
  `verify.key` is present under `\EFI\RustNT\`, all three are required and
  verified before mapping/execution via `COSM-KERNEL/src/rustnt_pkg.rs`
  (zero-heap `no_std` `cosm-app/1` parser + `ed25519-dalek` `serial` backend +
  SHA-256). Verified by `COSM-KERNEL/scripts/test-rustnt-win-console.sh`
  (16 cases: disk output, swap, missing, corrupt, WinPE CUI probe, unresolved
  import, DLL swap, missing DLL, corrupt DLL, WinPE GUI probe, missing user32,
  corrupt user32, signed OK, tampered PE, bad signature, missing signature).
- Own clean-room DLLs: `rustnt/crates/loader/tests/fixtures/own_kernel32.c`,
  `own_user32.c`, and `own_gdi32.c` build `kernel32.dll` (plus the
  `kernel32_alt.dll` banner variant), `user32.dll`, and `gdi32.dll` via
  `rustnt/scripts/build-own-dll.sh`. They are freestanding PE32+ DLLs with no
  imports: serial console via COM1 port I/O, deterministic tick, bump heap,
  page-pool virtual memory, module/export lookup, and an `ExitProcess` hook
  passed through `CosmDllAttach` (`kernel32`), while `user32`/`gdi32` route
  window lifecycle, messages, timers, paint boundaries, brushes, FillRect,
  and TextOut through the same `HostServices` table. COSM-KERNEL resolves
  application imports strictly from the loaded DLL export tables
  (`pe-runtime::find_export`); there is no built-in API fallback in the
  COSM-KERNEL stage. Missing or corrupt required DLLs fail (`DllOpen` /
  `DllBadPeHeader`), and swapping the DLL changes the emitted banner.
- WinPE CUI surface (clean-room kernel32 stubs in `COSM-KERNEL/src/rustnt_win.rs`):
  `GetStdHandle`, `GetFileType`, `WriteFile`, `WriteConsoleA`,
  `GetCommandLineA`, `GetEnvironmentVariableA`
  (`COSM=sovereign`, `RUSTNT=winpe`), `GetLastError`/`SetLastError`,
  `GetCurrentProcessId`, `GetCurrentThreadId`, `GetTickCount`, `Sleep`,
  `GetProcessHeap`/`HeapAlloc`/`HeapFree` (bump heap), `VirtualAlloc`/
  `VirtualFree` (page pool), `GetModuleHandleA`/`GetProcAddress`, `ExitProcess`.
  Fixture `rustnt/crates/loader/tests/fixtures/winpe_cui.c` builds
  `winpe_cui.exe` (prints `WINPE CUI START` ... `WINPE CUI OK`, exits 42);
  `winpe_unknown.exe` is the same PE with one import renamed to prove
  unresolved imports fail before entry.

## 2. Rendering — Xwin unified

- All rendering goes through Xwin (TUFF-Xwin / Waybroker). Linux
  hosts receive every frame via `rustnt/crates/xwin_host_adapter`
  (Unix socket, one JSON line per message) and `xwin_bridge`'s
  `XwinAdapter` trait.
- `crates/win32` (Win32Gui / WinRustShellSurface) only emits
  `GdiCommand` / `WindowMessage` through `XwinAdapter`; it never
  writes directly to a framebuffer. The UEFI `gop_gui` mode is a
  light-theme frame rendered on the GOP framebuffer for boot-time
  verification only.
- COSM-KERNEL Xwin GUI stage (`COSM-KERNEL/src/rustnt_xwin.rs`, feature
  `rustnt-win-console`): a no-heap, fixed-table `XwinAdapter` host. Our
  `user32.dll`/`gdi32.dll` call `HostServices` callbacks for surface
  create/destroy, show/visibility, client rect, BeginPaint/EndPaint, GDI
  fill/text, PostMessage/SendMessage, and SetTimer/KillTimer. EndPaint builds
  an XRGB8888 pixel payload in a static buffer, checks dimensions, increments
  the surface generation (stale generations rejected), computes a checksum,
  and emits `FRAME_COMMIT` / `FRAME_PRESENTED` markers. No framebuffer is
  written. Fixture `winpe_gui.c` builds `winpe_gui.exe` (13,197 bytes,
  imports only KERNEL32/USER32/GDI32, exits 42).
- Default theme (optional): `B00merang-Project/Windows-10` light theme
  (see `docs/XWIN_RECOMMENDED_THEME.md`).

## 3. System calls — COSM kernel

- `rustnt/crates/syscall` and `rustnt/crates/pal` (`CosmPalAdapter<T>`,
  `CosmCallFrame` / `CosmCallPayload` version `1`, `CosmOp` mapping in
  `docs/COSM_PAL_MAPPING.md`) route system calls through the COSM kernel
  without dropping `range.len`, `VmProtection`, `subject.exec_epoch`,
  `target.generation`, or `RequestKey` fields; `object_check` and `io_query`
  forward to the transport and default fail-closed. `MockPal` is the
  deterministic pre-hardware backend; `TUFF-Call` wire opcodes remain
  unconfirmed (see COSM_PAL_MAPPING OPEN items) and are not asserted here.

## 4. Application build / sign / install / update / distribution

- `rustnt/tools/cosm-app` (standalone std Rust tool, not a workspace member)
  implements the clean-room app pipeline. No Microsoft OS/system DLLs are
  accepted: the PE32+ import directory is parsed and every imported DLL must
  be in the allowed set `kernel32.dll`, `user32.dll`, `gdi32.dll`; the
  manifest's import list must match the parsed imports exactly.
- `keygen` creates an Ed25519 key pair (`signing.key` 0600, `verify.key`);
  `pack` builds `manifest.json` (schema `cosm-app/1`, name/version/entry/
  payload SHA-256/size/imports/public key) and `signature.ed25519`
  (Ed25519 over the exact manifest bytes) plus the payload file.
- `verify` checks signature, public-key match, manifest hash, payload
  SHA-256/size, PE import policy, and manifest-vs-PE import equality.
- `install` copies only a verified package into
  `ROOT/apps/NAME/VERSION/` and sets `ROOT/apps/NAME/current`; duplicate
  installs are rejected unless `--force`.
- `update` requires the new version to be strictly greater than `current`
  (downgrade guard). `rollback` explicitly selects the highest installed
  version below `current`.
- `publish` verifies and stores a package under
  `REPO/packages/NAME/VERSION/` and updates `REPO/index.json`
  (`cosm-app-index/1`). `fetch` copies a named/versioned package out of the
  repo, `list` enumerates the index. Fetched packages still require
  `verify`/`install` (signature + payload hash re-checked).
- Fixture `winpe_bad_import.c` -> `winpe_bad_import.exe` imports
  `ADVAPI32.dll` and is used as the negative policy case.

## 4. Verification

```bash
bash rustnt/scripts/run-win-test-env.sh   # workspace tests + PE runner + UEFI suite
bash rustnt/uefi_runner/run_uefi_tests.sh  # 9 OVMF cases (real FAT32 ESP disk PE)
bash rustnt/pe_runner/run_tests.sh         # 8 long-mode PE runner modes
bash COSM-KERNEL/scripts/test-rustnt-win-console.sh  # COSM-KERNEL body hosts disk PE + GUI + signed pkg (16 cases)
bash rustnt/scripts/test-cosm-app.sh      # 25 app build/sign/install/update/distribution checks
```
