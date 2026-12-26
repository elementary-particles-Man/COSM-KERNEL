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
  (LocateProtocol@0x140, OpenVolume@+0x08, File.Open@+0x08,
  Read@+0x18, GetSize@+0x38) and falls back to the embedded fixture
  on any failure. The proven 5-mode OVMF suite boots a real FAT32
  ESP image built with `mkfs.vfat` + `mmd`/`mcopy`.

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
bash rustnt/uefi_runner/run_uefi_tests.sh  # real FAT32 ESP under OVMF
bash rustnt/pe_runner/run_tests.sh         # 8 long-mode PE runner modes
```
