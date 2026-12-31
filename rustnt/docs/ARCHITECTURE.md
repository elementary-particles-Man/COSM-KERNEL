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
  loads `\EFI\RustNT\hello_win.exe` through UEFI SimpleFileSystem, runs it
  via `pe-runtime`, captures `ExitProcess` back into the kernel context, and
  continues into the canonical kernel runtime. Verified by
  `COSM-KERNEL/scripts/test-rustnt-win-console.sh` (6 cases: disk output,
  swap, missing, corrupt, WinPE CUI probe, unresolved import).
- WinPE CUI surface (clean-room kernel32 stubs in `COSM-KERNEL/src/rustnt_win.rs`):
  `GetStdHandle`, `GetFileType`, `WriteFile`, `WriteConsoleA`, `ReadFile`-class
  console detection, `GetCommandLineA`, `GetEnvironmentVariableA`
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
- Default theme (optional): `B00merang-Project/Windows-10` light theme
  (see `docs/XWIN_RECOMMENDED_THEME.md`).

## 3. System calls — COSM kernel

- `rustnt/crates/syscall` and `rustnt/crates/pal` (`CosmPalAdapter<T>`,
  `CosmOp` mapping in `docs/COSM_PAL_MAPPING.md`) route system calls
  through the COSM kernel. `MockPal` is the deterministic pre-hardware
  backend; `TUFF-Call` wire opcodes remain unconfirmed (see COSM_PAL_MAPPING
  OPEN items) and are not asserted here.

## 4. Verification

```bash
bash rustnt/scripts/run-win-test-env.sh   # workspace tests + PE runner + UEFI suite
bash rustnt/uefi_runner/run_uefi_tests.sh  # 9 OVMF cases (real FAT32 ESP disk PE)
bash rustnt/pe_runner/run_tests.sh         # 8 long-mode PE runner modes
bash COSM-KERNEL/scripts/test-rustnt-win-console.sh  # COSM-KERNEL body hosts disk PE
```
