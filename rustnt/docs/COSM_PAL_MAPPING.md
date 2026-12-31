# RustNT COSM PAL マッピング仕様

> 最終同期: 2027-01-01（基準コミット `4a092424cdf39064122e5464f375edb87b3ebd65`）

## 1. 概要

本書は、RustNT の `CosmPalAdapter<T>` が提供する論理操作 `CosmOp` / `CosmCallPayload`（`COSM_CALL_FRAME_VERSION = 1`）と、将来の実 `TUFF-Call` 接続における対応関係を規定する。
現行実装で確立済みの意味契約と不変条件を正本として同期し、未決の wire 事項（`TUFF-Call` opcode・実トランスポート符号化）を断定しない。

関連仕様ドラフト: [TUFF_CALL_AND_CPL3_CONTRACT_DRAFT.md](./TUFF_CALL_AND_CPL3_CONTRACT_DRAFT.md)

## 2. 現行 RustNT クレート構成（19 クレート）

ワークスペース内クレートは原則 `#![no_std]`（`xwin_host_adapter` は Linux ホスト向け `std`、`tools/cosm-app` はワークスペース外の独立 `std` ツール）とし、循環依存ゼロ・単方向依存を維持する。

| # | クレート | 主な責務 |
|---|----------|----------|
| 1 | `abi` | `NtStatus`, `Handle`, `IoStatusBlock`, `UnicodeString`, `ObjectAttributes`, `ClientId`, `X64SyscallFrame` |
| 2 | `pal` | `Pal` trait, `RequestKey`, `ResourceRef`, `SubjectRef`, `UserRange`, `MockPal`, `CosmPalAdapter<T>`, `CosmCallFrame` / `CosmCallPayload` |
| 3 | `core` | 基盤型・共通エラー・境界補助 |
| 4 | `ob` | NT オブジェクト管理 |
| 5 | `se` | セキュリティ・アクセス判定 |
| 6 | `ke` | スケジューラ・同期・待機基盤 |
| 7 | `ps` | プロセス・スレッド・PEB/TEB/TLS 基盤 |
| 8 | `mm` | 仮想メモリ管理 |
| 9 | `io` | I/O サブシステム |
| 10 | `cm` | 構成管理（レジストリ相当） |
| 11 | `ipc` | IPC 基盤 |
| 12 | `loader` | PE32+ 解析・検証・テストフィクスチャ |
| 13 | `pe_runtime` | 共有 `no_std` PE32+ ローダー（マップ・再配置・IAT・エクスポート検索・TLS コールバック、`uefi_runner` / `COSM-KERNEL` 共用） |
| 14 | `syscall` | NT システムコールディスパッチ |
| 15 | `ntdll` | ユーザー側 NT API 層 |
| 16 | `win32` | Win32 API / GUI コマンド発行層 |
| 17 | `recovery` | 隔離・独立復旧基盤 |
| 18 | `xwin_bridge` | `no_std` Xwin 描画コマンド / wire エンコーダ |
| 19 | `xwin_host_adapter` | Linux ホスト側 Unix ソケットアダプタ（`std`） |

補足:
- 独立バイナリ/ツール: `pe_runner`（Multiboot 64-bit 検証）、`uefi_runner`（OVMF 実 FAT32 ESP 検証）、`tools/cosm-app`（ビルド/Ed25519 署名/検証/インストール/更新/ロールバック/配布）。
- `COSM-KERNEL` 統合: `COSM-KERNEL/src/rustnt_win.rs` / `rustnt_xwin.rs` / `rustnt_pkg.rs`（`rustnt-win-console` feature）。

## 3. `CosmPalAdapter<T>` と `CosmOp` / `CosmCallPayload` の対応

正本ソース: [rustnt/crates/pal/src/cosm_adapter.rs](../crates/pal/src/cosm_adapter.rs)

`CosmCallFrame` は `version: u16`（現行 `1`）、`op: CosmOp`、`boot_epoch: u64`、`domain_epoch: u64`、`seq: u64`、`payload: CosmCallPayload` を保持し、**引数欠落ゼロ**でトランスポートへ引き渡す。

| `CosmOp` | `CosmCallPayload` | 主な保持引数（欠落禁止） | 返却 / 備考 |
|----------|-------------------|--------------------------|-------------|
| `DomainCreate` | `DomainCreate` | `quota_pages` | `ResourceRef { slot, generation }` |
| `DomainDestroy` | `DomainDestroy` | `domain: ResourceRef` | `()` |
| `TaskCreate` | `TaskCreate` | `domain: ResourceRef` | `ResourceRef { slot, generation }` |
| `VmReserve` | `VmReserve` | `domain`, `range: UserRange` | `()` |
| `VmMap` | `VmMap` | `domain`, `range: UserRange`, `prot: VmProtection` | `()`（`range.len` と `prot` を同時保持） |
| `VmProtect` | `VmProtect` | `domain`, `range: UserRange`, `prot: VmProtection` | `()`（`range.len` と `prot` を同時保持） |
| `VmUnmap` | `VmUnmap` | `domain`, `range: UserRange` | `()` |
| `WaitArm` | `WaitArm` | `task`, `wait_seq`, `deadline_ns: Option<u64>` | `()` |
| `WaitWake` | `WaitWake` | `task`, `wait_seq`, `status: NtStatus` | `bool` |
| `ObjectOpen` | `ObjectOpen` | `namespace_hash`, `subject: SubjectRef`（`exec_epoch` 含む）, `mode` | `Result<ResourceRef, ObjectCheckResult>` |
| `ObjectCheck` | （read-only query） | `namespace_hash`, `subject`, `mode` | `CosmTransport::object_check` へ転送（既定 `Denied`） |
| `IoSubmit` | `IoSubmit` | `key: RequestKey`（全 3 項目）, `target: ResourceRef`（`generation` 含む）, `offset`, `len`, `is_write` | `()` |
| `IoCancel` | `IoCancel` | `key: RequestKey` | `bool` |
| `IoQuery` | （read-only query） | `key: RequestKey` | `CosmTransport::io_query` へ転送（既定 `None`） |
| `StoreCommit` | `StoreCommit` | `key`, `data_id`, `expected_gen` | `StoreCommitResult { new_generation, committed }` |
| `RevokeBarrier` | `RevokeBarrier` | `authority_epoch` | `()` |
| `AuditEmit` | `AuditEmit` | `key`, `kind: AuditEventKind`, `status: NtStatus` | `u64` |
| `QueryAuthorityEpoch` | （read-only query） | なし | `CosmTransport::authority_epoch()`（既定 `0`） |

### OPEN 事項（wire 未確定）

- 実 `TUFF-Call` の wire opcode 番号は未決であり、本書では確定値として扱わない（ドラフト案は `TUFF_CALL_AND_CPL3_CONTRACT_DRAFT.md` 参照）。
- バイナリ構造体パッキング、アライメント、エラーコード変換テーブルの最終凍結は新規決定待ち。

## 4. 達成済み不変条件

| ID | 不変条件 |
|----|----------|
| I1 | `UnconnectedCosmTransport` は成功を偽装せず `STATUS_NOT_IMPLEMENTED` / `Denied` / `None` / `0` を返す |
| I2 | `CosmCallFrame` は `version`・`boot_epoch`・`domain_epoch`・`seq`・型付き `payload` を欠落なく保持する |
| I3 | `VmMap` / `VmProtect` は `range.addr`・`range.len`・`prot` を同時に保持する |
| I4 | `ObjectOpen` は `subject.task.generation` と `subject.exec_epoch` を保持する |
| I5 | `IoSubmit` は `RequestKey` 全 3 フィールドと `target.generation` を保持する |
| I6 | `object_check` / `io_query` は read-only 問い合わせとしてトランスポートへ転送され、既定 fail-closed |
| I7 | `MockPal` における状態遷移は決定的である |
| I8 | 境界条件を逸脱する `UserRange`・PE ヘッダ・署名パッケージを拒否する |
| I9 | 循環依存ゼロを維持する |
| I10 | Microsoft 製 OS・システム DLL・外部ローダーを一切介在させない |

## 5. 検証層（QEMU WIN テスト環境 5 段階 — PASS 確認済み）

```bash
bash rustnt/scripts/run-win-test-env.sh
```

1. RustNT workspace & E2E テスト（`no_std` ワークスペース全クレート）
2. 64-bit Long Mode WinPE/PE32+ QEMU runner（8 modes）
3. Real UEFI (OVMF) → Win PE32+ runner（9 cases、実 FAT32 ESP）
4. `COSM-KERNEL` 本体 → Win console / 自作 DLL / Xwin GUI / 署名済み `cosm-app/1` 検証（16 cases）
5. `cosm-app` ビルド / Ed25519 署名 / 検証 / インストール / 更新 / ロールバック / 配布（25 checks）

## 6. 実機・CPL3 接続に向けた残作業

| ID | 残作業 | 状態 |
|----|--------|------|
| O1 | 実 `TUFF-Call` ABI / wire opcode 確定 | ドラフト起草済（`TUFF_CALL_AND_CPL3_CONTRACT_DRAFT.md`） |
| O2 | `CosmCallPayload` ↔ wire 符号化・返却・エラー変換確定 | ドラフト起草済 |
| O3 | `COSM-KERNEL` CPL3 GDT/TSS (`RSP0`)・ユーザページテーブル・trap entry/return | ドラフト起草済 |
| O4 | ユーザ例外の局所化・ドメイン単位独立復旧の接続 | ドラフト起草済 |
| O5 | Xwin 実サービス接続（Host 検証と Baremetal 接続を区別） | 継続 |
| O6 | 実機試験手順・障害注入試験の実施 | 未着手 |
