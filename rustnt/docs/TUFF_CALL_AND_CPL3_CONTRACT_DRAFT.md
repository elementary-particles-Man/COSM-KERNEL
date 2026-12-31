# TUFF-Call ABI & CPL3 隔離 接続仕様（確定版）

> 状態: **ACCEPTED（D1〜D4 採用・整合 1〜8 反映済み）**
> 基準コミット: `8cae154cfaf191849406d89195a5503edc6dc88d`
> 関連正本: [COSM_PAL_MAPPING.md](./COSM_PAL_MAPPING.md), [ARCHITECTURE.md](./ARCHITECTURE.md)

本書は、COSM-KERNEL 本体と RustNT を **CPL3 隔離・COSM 物理資源管理権限・RustNT 独立復旧・完全決定論** を維持したまま接続するための確定仕様である。既存設計の再審議・カーネル全体の再設計は行わない。

---

## 1. 確定した設計方針（D1〜D4）

| ID | 決定事項 | 採用内容 |
|----|----------|----------|
| **D1** | wire opcode 体系 | カテゴリ別 opcode 方式（第 2.2 節） |
| **D2** | x86_64 侵入機構 | **`SYSCALL` / `SYSRET`** 方式（明示的スタック切替＋安全な `IRETQ` フォールバック） |
| **D3** | フレーム受け渡し | ユーザー空間 → カーネル空間バッファへの明示的コピー方式（TOCTOU 防止・引数欠落ゼロ） |
| **D4** | ユーザ仮想アドレス配置 | 用途別固定領域・領域内決定論的割当方式（第 3.2 節） |

既存 TUFF-Call 設計との照合（整合項目 8）: リポジトリ内（`COSM-KERNEL/src`, `rustnt/docs`, `rustnt/crates/pal`, `docs`）に既定の TUFF-Call opcode 番号表・実装は存在しないことを確認済み。将来、別正本で既定番号・権限契約が確定した場合はそちらを優先する。

---

## 2. 共通 ABI 意味契約（アーキテクチャ非依存・wire 固定レイアウト）

Rust 内部の型レイアウト（`#[repr(Rust)]` や enum discriminant の暗黙配置）には一切依存しない。**全マルチバイト整数は little-endian（LE）**、全オフセット・幅を明示する。

### 2.1 要求ヘッダ `TuffCallHeader`（40 bytes、8-byte aligned）

| Offset | Width | Field | 符号化 / 制約 |
|--------|-------|-------|---------------|
| `0x00` | 4 | `magic` | **LE バイト列 `[0x54, 0x55, 0x46, 0x46]`（ASCII `"TUFF"`、`u32::from_le_bytes(*b"TUFF") == 0x4646_5554`）** |
| `0x04` | 2 | `version` | `u16` LE。現行 `1`（`COSM_CALL_FRAME_VERSION`） |
| `0x06` | 2 | `opcode` | `u16` LE。第 2.2 節のカテゴリ別番号 |
| `0x08` | 4 | `flags` | `u32` LE。予約、`0` 以外は `STATUS_INVALID_PARAMETER` |
| `0x0C` | 4 | `payload_len` | `u32` LE。直後に続く型付き payload の厳密なバイト長 |
| `0x10` | 8 | `boot_epoch` | `u64` LE。カーネル実 `boot_epoch` と照合 |
| `0x18` | 8 | `domain_epoch` | `u64` LE。呼出元ドメインの実 `domain_epoch` と照合 |
| `0x20` | 8 | `seq` | `u64` LE。ドメイン内の要求シーケンス番号 |

**セキュリティ不変条件（整合項目 7）**:
- 呼出元の権限・`boot_epoch`・`domain_epoch`・`subject.task`・`subject.exec_epoch` は、**必ずカーネル側の実行コンテキスト（現在のドメイン/タスク表）と照合する**。入力フレームの自己申告値のみを信用してはならない。
- 不一致・失効・権限不足の場合は状態変更を行わず `STATUS_ACCESS_DENIED` で拒否する。
- ユーザー空間のポインタはカーネル側固定バッファへコピーした後にのみ解析する（TOCTOU 防止）。

### 2.2 カテゴリ別 opcode & 型付き Payload（wire 固定幅）

共通プリミティブ符号化（すべて LE）:
- `ResourceRef` (16 B): `slot: u64` (`+0x00`), `generation: u64` (`+0x08`)
- `SubjectRef` (24 B): `task: ResourceRef` (`+0x00`), `exec_epoch: u64` (`+0x10`)
- `UserRange` (16 B): `addr: u64` (`+0x00`), `len: u64` (`+0x08`)
- `RequestKey` (24 B): `boot_epoch: u64` (`+0x00`), `domain_epoch: u64` (`+0x08`), `seq: u64` (`+0x10`)
- `VmProtection` (`u32`): `0=None`, `1=ReadOnly`, `2=ReadWrite`, `3=ExecuteRead`, `4=ExecuteReadWrite`
- `ObjectOpenMode` (`u32`): `0=Read`, `1=Write`, `2=ReadWrite`, `3=Execute`
- `ObjectCheckResult` (`u32`): `0=Allowed`, `1=Denied`, `2=Invisible`
- `AuditEventKind` (`u32`): `0=DomainStart`, `1=DomainStop`, `2=RevokeBarrier`, `3=AccessDenied`, `4=SyscallError`, `5=StoreCommit`, `6=PanicRecovery`

| Opcode | Operation | Req Payload Len & Layout | Reply Payload Len & Layout |
|--------|-----------|--------------------------|----------------------------|
| `0x0001` | `DomainCreate` | `8 B`: `quota_pages: u64` | `16 B`: `domain: ResourceRef` |
| `0x0002` | `DomainDestroy` | `16 B`: `domain: ResourceRef` | `0 B` |
| `0x0003` | `TaskCreate` | `16 B`: `domain: ResourceRef` | `16 B`: `task: ResourceRef` |
| `0x0010` | `VmReserve` | `32 B`: `domain(16), range(16)` | `0 B` |
| `0x0011` | `VmMap` | `40 B`: `domain(16), range(16), prot:u32, _pad:u32` | `0 B` |
| `0x0012` | `VmProtect` | `40 B`: `domain(16), range(16), prot:u32, _pad:u32` | `0 B` |
| `0x0013` | `VmUnmap` | `32 B`: `domain(16), range(16)` | `0 B` |
| `0x0020` | `WaitArm` | `40 B`: `task(16), wait_seq:u64, has_deadline:u32, _pad:u32, deadline_ns:u64` | `0 B` |
| `0x0021` | `WaitWake` | `32 B`: `task(16), wait_seq:u64, status:i32, _pad:u32` | `8 B`: `woke:u32, _pad:u32` |
| `0x0030` | `ObjectOpen` | `40 B`: `namespace_hash:u64, subject(24), mode:u32, _pad:u32` | `24 B`: `result:u32, _pad:u32, handle:ResourceRef(16)` |
| `0x0031` | `ObjectCheck` | `40 B`: `namespace_hash:u64, subject(24), mode:u32, _pad:u32` | `8 B`: `result:u32, _pad:u32` |
| `0x0040` | `IoSubmit` | `64 B`: `key(24), target(16), offset:u64, len:u64, is_write:u32, _pad:u32` | `0 B` |
| `0x0041` | `IoCancel` | `24 B`: `key(24)` | `8 B`: `cancelled:u32, _pad:u32` |
| `0x0042` | `IoQuery` | `24 B`: `key(24)` | **`48 B`**: `found:u32, _pad:u32, key(24), comp_status:i32, _pad2:u32, information:u64` |
| `0x0050` | `StoreCommit` | `40 B`: `key(24), data_id:u64, expected_gen:u64` | `16 B`: `new_generation:u64, committed:u32, _pad:u32` |
| `0x0060` | `RevokeBarrier` | `8 B`: `authority_epoch:u64` | `0 B` |
| `0x0070` | `AuditEmit` | `32 B`: `key(24), kind:u32, status:i32` | `8 B`: `audit_seq:u64` |
| `0x0080` | `QueryAuthorityEpoch` | `0 B` | `8 B`: `authority_epoch:u64` |

※ `IoQuery` の返却 payload は **`found` + `Completion` の全情報（`key{boot, domain, seq}`, `status`, `information`）を一切欠落させずに保持**する（整合項目 4）。

### 2.3 返却ヘッダ `TuffCallReplyHeader`（16 bytes、8-byte aligned）

| Offset | Width | Field | 符号化 / 制約 |
|--------|-------|-------|---------------|
| `0x00` | 4 | `magic` | LE バイト列 `b"TUFF"`（`0x4646_5554`） |
| `0x04` | 2 | `version` | `u16` LE（`1`） |
| `0x06` | 2 | `reserved` | `0` |
| `0x08` | 4 | `status` | `i32` LE（`NtStatus`。**成功判定は `status >= 0`、失敗は `status < 0`** — 既存 `rustnt_abi::nt_success` と統一） |
| `0x0C` | 4 | `payload_len` | `u32` LE。直後に続く返却 payload の厳密なバイト長 |

`status < 0` の場合、返却 payload は原則 `0 B`（`ObjectOpen` の拒否など明示契約がある場合を除く）。未対応／未知エラー時は `STATUS_UNSUCCESSFUL` に正規化する。

---

## 3. CPL3 実行環境・アドレス空間隔離

### 3.1 共通意味契約
- 各 RustNT ドメインは独立したユーザアドレス空間ルートを持つ。
- カーネルページは `USER_ACCESSIBLE` を持たない。
- W^X を原則とし、PE ロード後のコードは `ExecuteRead`、データ/スタック/PEB/TEB/TLS は `ReadWrite | NO_EXECUTE`。
- ユーザ由来例外（`#PF` / `#GP` / `#UD` / `#DE`）はカーネル停止させず、当該タスク／ドメインのみを停止・回収し、監査記録のうえカーネルおよび他ドメインを継続する。

### 3.2 用途別固定領域・決定論的割当（D4）

| 用途 | 仮想アドレス範囲（x86_64 48-bit canonical ユーザ空間） | 割当方針 |
|------|-------------------------------------------------------|----------|
| Guard (NULL) | `0x0000_0000_0000_0000 .. 0x0000_0000_0001_0000` | 常時未マップ |
| カーネル/MMIO 予約域 | `PML4[0..=1]`（`0x0000_0000_0000_0000 .. 0x0000_00FF_FFFF_FFFF`） | QEMU q35 実測: `PML4[0]`=identity map、`PML4[1]`=PCI 64-bit MMIO (`0x5003`)。ユーザ割当禁止 |
| アプリ PE イメージ | `0x0000_0800_0000_0000 .. 0x0000_0800_0FFF_FFFF`（`PML4[16]`） | 決定論的固定ベース（実証済） |
| ユーザスタック/通信領域 | `0x0000_0800_1000_0000 .. 0x0000_0800_1FFF_FFFF` | スレッド別ガードページ付き（実証済） |
| 自作 DLL 群 | `0x0000_0800_2000_0000 .. 0x0000_0800_2FFF_FFFF` | スロット固定配置 |
| スレッド別 TEB / TLS | `0x0000_0800_3000_0000 + tid * 0x10000` | スレッドごとに 1 ページ以上分離 |
| ユーザヒープ / VM | `0x0000_0810_0000_0000 .. 0x0000_087F_FFFF_FFFF` | 領域内決定論的バンプ/フリーリスト |

---

## 4. x86_64 固有実装方式（SYSCALL / SYSRET・安全な返却）

### 4.1 GDT / TSS（`COSM-KERNEL/src/gdt.rs`）
- `SYSRET` 制約（`STAR` MSR）を満たすセレクタ順序: `kernel_code`, `kernel_data`, `user_data` (DPL=3), `user_code` (DPL=3), `tss`。
- `TSS.privilege_stack_table[0]`（`RSP0`）は **割込・例外時の Ring3 → Ring0 遷移用** として設定する。
- **重要（整合項目 2）**: `SYSCALL` 命令は `TSS.RSP0` による自動スタック切替を行わない。入口アセンブリで **明示的に** カーネルスタックへ切り替える。

### 4.2 `SYSCALL` 入口契約
1. `SYSCALL` 突入時、CPU は `RCX = user RIP`, `R11 = user RFLAGS`, `RIP = LSTAR`, `RSP = user RSP`（未切替）。`SFMASK` で `IF`（および `DF` / `TF`）をクリアする。
2. `swapgs`（per-CPU 領域を使用）でカーネル GS ベースへ切替。
3. ユーザ `RSP` を per-CPU スロットへ退避し、**明示的に当該タスクのカーネルスタックへ `RSP` を切替**。
4. `user RIP (RCX)`, `user RFLAGS (R11)`, `user RSP`, 呼出元引数レジスタ（`RDI = req_ptr`, `RSI = req_len`, `RDX = reply_ptr`, `R10 = reply_cap`）および callee-saved レジスタをカーネルスタック上に保存。
5. `req_ptr..req_ptr+req_len` および `reply_ptr..reply_ptr+reply_cap` が `USER_ADDR_MAX` 内の有効ユーザ領域であることを検証後、`req` をカーネルバッファへコピーしてディスパッチ。

### 4.3 `SYSRET` 返却条件検証と `IRETQ` フォールバック（整合項目 3）
`SYSRETQ` 実行前に以下を**すべて検証**する:
- 復帰先 `RCX`（user `RIP`）が **canonical かつ `0x0000_0000_0001_0000 <= rip <= 0x0000_7FFF_FFFF_FFFF`**。
- 復帰先 `R11`（user `RFLAGS`）の予約ビットをマスク（`IF = 1`, `IOPL = 0`, `TF/RF/NT` は安全値へ正規化）。
- 非 canonical・カーネル空間指し・不正セレクタ等で `SYSRETQ` が安全でない場合は:
  - 正常復帰可能な特殊フレーム（全レジスタ厳密復元が必要な場合）は **`IRETQ`** 経路へ分岐（`SS/RSP/RFLAGS/CS/RIP` を構築して `iretq`）。
  - ユーザ `RIP` 自体が不正（非 canonical 等）であれば復帰せず、**当該タスク／ドメインを局所的に異常終了**させ（`AuditEmit` 記録）、カーネル／他ドメインへ影響を与えない。

### 4.4 例外ハンドラ分岐（`COSM-KERNEL/src/interrupts.rs`）
- 割込スタックフレームの `CS & 3 == 3`（CPL3 由来）を判定し、カーネル停止（`fatal_exception_halt`）ではなくユーザ例外局所化ハンドラへ遷移する。
- `CS & 3 == 0`（CPL0 由来）は従来どおり fatal 停止経路を維持する。

---

## 5. 段階的実装チェックリスト

1. [x] 接続仕様確定（D1〜D4・整合 1〜8 反映）
2. [ ] `COSM-KERNEL/src/gdt.rs`: `user_code` / `user_data` / `TSS.RSP0` 追加
3. [ ] `COSM-KERNEL/src/interrupts.rs`: `CS & 3 == 3` 判定によるユーザ例外局所化フック追加
4. [ ] `COSM-KERNEL/src/memory/paging.rs`: 4 KiB ユーザページ map/protect/unmap・ドメイン別 PML4 生成/解放
5. [ ] `TUFF-Call` ディスパッチャ（wire LE codec + `SYSCALL`/`SYSRET`/`IRETQ` 経路）実装＋QEMU CPL3 プローブ
6. [ ] `rustnt/crates/pal` の `CosmTransport` を実 `TUFF-Call` へ接続
7. [ ] 実 PE / DLL の CPL3 実行・独立復旧・Xwin 実接続
