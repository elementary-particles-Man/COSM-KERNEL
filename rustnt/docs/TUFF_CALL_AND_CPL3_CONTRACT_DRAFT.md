# TUFF-Call ABI & CPL3 隔離 最小接続仕様ドラフト

> 状態: **DRAFT（レビュー待ち・新規決定事項のみ承認対象）**
> 基準コミット: `4a092424cdf39064122e5464f375edb87b3ebd65`
> 関連正本: [COSM_PAL_MAPPING.md](./COSM_PAL_MAPPING.md), [ARCHITECTURE.md](./ARCHITECTURE.md)

本書は、COSM-KERNEL 本体と RustNT を **CPL3 隔離・COSM 物理資源管理権限・RustNT 独立復旧・完全決定論** を維持したまま接続するための最小仕様ドラフトである。カーネル全体の再設計は行わない。

---

## 1. 既存設計から導出可能な事項（再審議しない）

以下は既存コード・確定文書で規定済みであり、本ドラフトでは前提として継承する。

- **権限境界**: 物理メモリ・ページテーブル・割り込み・ドメイン寿命の正本は COSM-KERNEL 側が保持する。RustNT の論理ストア（`BTreeMap` 等）は Mock 専用とし、本番では実物理ページを正本とする。
- **隔離原則**: ユーザー PE / DLL は CPL3 で実行し、カーネル空間・他ドメインへの直接アクセスを許さない。
- **世代・epoch 整合**: すべての呼出は `boot_epoch`・`domain_epoch`・`seq`（および資源参照の `generation`、`subject.exec_epoch`）を必須とし、失効・不一致要求は fail-closed で拒否する。
- **型付きペイロード契約**: `CosmCallFrame`（`version = 1`）および `CosmCallPayload` の全引数を 1 ビットも欠落させずに運ぶ（`4a09242` で確立済み）。
- **既存資産保全**: `pe-runtime`・自作 `kernel32`/`user32`/`gdi32`・`rustnt_xwin`（Xwin 境界）・`rustnt_pkg`（Ed25519 + SHA-256）・`cosm-app`（署名・更新・ロールバック・配布）および QEMU 5 段階テストをすべて維持する。
- **既存 ABI 型**: `rustnt_abi` に `NtStatus`・`Handle`・`IoStatusBlock`・`UnicodeString`・`ObjectAttributes`・`ClientId`・`X64SyscallFrame`（64 bytes, 8-byte align）が定義済み。
- **クリーンルーム原則**: Microsoft 製 OS / ローダー / システム DLL を一切介在させない。

---

## 2. 共通 ABI 意味契約（アーキテクチャ非依存）

### 2.1 `TUFF-Call` 呼出フレーム（概念契約）

```text
TuffCallHeader (little-endian, 8-byte aligned):
  magic:        u32   // 新規決定: 例 0x5455_4646 ("TUFF")
  version:      u16   // 既存導出: COSM_CALL_FRAME_VERSION (1)
  opcode:       u16   // 下記 2.2 の論理 opcode
  flags:        u32   // 予約（0 以外は INVALID_PARAMETER）
  payload_len:  u32   // 後続 payload のバイト長
  boot_epoch:   u64
  domain_epoch: u64
  seq:          u64
```

- ユーザー空間から渡されるフレームポインタ・`payload_len` は **COSM-KERNEL 側で境界検証・カーネル側バッファへのコピー後に解釈**する（TOCTOU 防止）。
- 未対応 `version`・未定義 `opcode`・非ゼロ `flags`・`payload_len` 不一致は即座に拒否し、状態を変更しない。

### 2.2 `CosmOp` / `CosmCallPayload` ↔ `TUFF-Call` opcode 対応案

> ※ 具体的な opcode 数値は **第 5 節の新規決定事項（D1）** とする。

| 提案 opcode | `CosmOp` | `CosmCallPayload` / query | 必須入力 | 返却値 |
|-------------|----------|---------------------------|----------|--------|
| `0x0001` | `DomainCreate` | `DomainCreate` | `quota_pages` | `(slot, generation)` |
| `0x0002` | `DomainDestroy` | `DomainDestroy` | `domain` | `()` |
| `0x0003` | `TaskCreate` | `TaskCreate` | `domain` | `(slot, generation)` |
| `0x0010` | `VmReserve` | `VmReserve` | `domain`, `range{addr, len}` | `()` |
| `0x0011` | `VmMap` | `VmMap` | `domain`, `range{addr, len}`, `prot` | `()` |
| `0x0012` | `VmProtect` | `VmProtect` | `domain`, `range{addr, len}`, `prot` | `()` |
| `0x0013` | `VmUnmap` | `VmUnmap` | `domain`, `range{addr, len}` | `()` |
| `0x0020` | `WaitArm` | `WaitArm` | `task`, `wait_seq`, `deadline_ns?` | `()` |
| `0x0021` | `WaitWake` | `WaitWake` | `task`, `wait_seq`, `status` | `woke: u64 (0/1)` |
| `0x0030` | `ObjectOpen` | `ObjectOpen` | `namespace_hash`, `subject{task, exec_epoch}`, `mode` | `(slot, generation)` |
| `0x0031` | `ObjectCheck` | read-only query | `namespace_hash`, `subject{task, exec_epoch}`, `mode` | `ObjectCheckResult` |
| `0x0040` | `IoSubmit` | `IoSubmit` | `key{boot, domain, seq}`, `target`, `offset`, `len`, `is_write` | `()` |
| `0x0041` | `IoCancel` | `IoCancel` | `key{boot, domain, seq}` | `cancelled: u64 (0/1)` |
| `0x0042` | `IoQuery` | read-only query | `key{boot, domain, seq}` | `found + Completion` |
| `0x0050` | `StoreCommit` | `StoreCommit` | `key`, `data_id`, `expected_gen` | `(new_gen, committed)` |
| `0x0060` | `RevokeBarrier` | `RevokeBarrier` | `authority_epoch` | `()` |
| `0x0070` | `AuditEmit` | `AuditEmit` | `key`, `kind`, `status` | `audit_seq` |
| `0x0080` | `QueryAuthorityEpoch` | read-only query | なし | `authority_epoch` |

- `VmMap` / `VmProtect` は **4 引数パックによる `range.len` 欠落を禁止**し、必ず `payload` 構造体として `addr`, `len`, `prot` を同時に渡す。
- `ObjectOpen` / `ObjectCheck` は `subject.task.generation` と `subject.exec_epoch` を必ず渡す。
- `IoSubmit` / `IoCancel` / `IoQuery` は `RequestKey` 全 3 フィールドと `target.generation` を必ず渡す。

### 2.3 呼出・返却・エラー変換契約

```text
TuffCallReply (little-endian, 8-byte aligned):
  status: i32   // NtStatus 互換（>= 0 成功、< 0 失敗）
  _pad:   u32   // 0
  val0:   u64
  val1:   u64
```

最小エラー変換表（COSM 内部結果 → `NtStatus`）:

| COSM 側条件 | `NtStatus` | 備考 |
|-------------|------------|------|
| 成功 | `STATUS_SUCCESS` (`0`) | 副作用確定済 |
| 未実装 / 未接続 | `STATUS_NOT_IMPLEMENTED` | 成功を偽装しない |
| 未知 opcode / version / flags / 長さ不整合 | `STATUS_INVALID_PARAMETER` | 状態変更なし |
| 無効・失効 `generation` / `exec_epoch` / `domain_epoch` | `STATUS_ACCESS_DENIED` | fail-closed |
| `UserRange` 境界逸脱 / 未マップアクセス | `STATUS_ACCESS_VIOLATION` | 呼出元ドメインのみ失敗 |
| 既存マップ衝突 / 上限超過 | `STATUS_CONFLICTING_ADDRESSES` | |
| 対象未検出 | `STATUS_OBJECT_NAME_NOT_FOUND` | |
| `StoreCommit` の `expected_gen` 不一致 | `STATUS_RETRY` または `committed = 0` | 呼出元が再試行判定 |
| 取消済 I/O | `STATUS_CANCELLED` | 完了通知と排他 |

---

## 3. CPL3 実行環境・アドレス空間隔離（共通意味契約）

1. **ドメイン単位のページテーブル分離**:
   - 各 RustNT ドメインは独立したユーザアドレス空間ルート（x86_64 では CR3 / PML4）を持つ。
   - カーネル空間ページには `USER_ACCESSIBLE` を付与せず、ユーザ空間からは読取・書込・実行のいずれも不可とする。
   - ユーザ空間は `0x0000_0000_0001_0000 ..= 0x0000_7FFF_FFFF_FFFF`（`USER_ADDR_MAX`）内に収める。
2. **W^X 方針**:
   - コード領域は `ExecuteRead`、データ/スタック/PEB/TEB/TLS は `ReadWrite`（`NO_EXECUTE`）。
   - PE ロード時の一時的書込可能マッピングは、再配置・IAT 結合完了後に保護属性を切り替える。
3. **スレッド固有領域**:
   - 同一プロセス内でも TEB / TLS スロットはスレッドごとに一意のユーザページへ配置する（固定単一アドレスの共有を廃止）。
4. **ユーザ例外の局所化 & 独立復旧**:
   - CPL3 で発生した `#PF` / `#GP` / `#UD` / `#DE` はカーネルパニックにしない。
   - 例外を起こしたタスク／ドメインのみを停止し、`AuditEmit` を記録した上で、カーネルおよび他ドメインの実行を継続する。
   - ドメイン破棄時は当該ドメインの全ページフレーム・ハンドル・待機・未完 I/O を回収し、`domain_epoch` / `authority_epoch` を前進させて旧参照を無効化する。

---

## 4. x86_64 固有の実装方式（共通意味契約と分離）

以下は `COSM-KERNEL` の x86_64 ターゲットに対する具体的な実装手段であり、将来の他アーキテクチャでは同等の機構に差し替える。

1. **GDT / TSS 拡張（`COSM-KERNEL/src/gdt.rs`）**:
   - 既存: `kernel_code`, `kernel_data`, `tss`（`DOUBLE_FAULT_IST_INDEX` のみ）。
   - 追加: `user_code`（DPL=3）, `user_data`（DPL=3）、および `TSS.privilege_stack_table[0]`（`RSP0`: trap / syscall 侵入用カーネルスタック）。
   - `SYSRET` 互換のためセレクタ順序を `kernel_code`, `kernel_data`, `user_data`, `user_code`（`STAR` MSR 制約に適合）とする。
2. **ページング拡張（`COSM-KERNEL/src/memory/paging.rs`）**:
   - 既存 2 MiB sparse identity map をカーネル用テンプレートとして維持し、ドメイン生成時に **4 KiB ページ対応のユーザマッピング関数**（`USER_ACCESSIBLE` ビット付き）を追加する。
   - `CanonicalFrameAllocator` を通じて物理フレームを割り当て、ドメイン破棄時に解放する。
3. **Trap Entry / Return 経路**:
   - **入口候補**: `syscall`/`sysret`（`EFER.SCE`, `STAR`, `LSTAR`, `SFMASK`）と `int 0x80`（互換/初期疎通）の 2 案あり、第 5 節 **D2** で確定する。
   - 共通レジスタ保存には既存の `rustnt_abi::X64SyscallFrame`（64 bytes: `rax, r10, rdx, r8, r9, rsp, rip, rflags`）を再利用する。
   - `rax` = `TuffCallHeader` ポインタ（または番号）、返却 `rax` = `NtStatus`（符号拡張）。`rflags` には `IF` を復元し、ユーザ `rip` が `USER_ADDR_MAX` 以下かつ canonical であることを `sysret` 前に必ず検証する。
4. **例外ハンドラ分岐（`COSM-KERNEL/src/interrupts.rs`）**:
   - 割込スタックフレームの `CS & 3 == 3`（CPL3 由来）であれば、カーネル停止ではなくユーザ例外局所化ハンドラへ遷移する。
   - `CS & 3 == 0`（CPL0 由来）は従来どおり fatal 停止経路を維持する。

---

## 5. 新規決定が必要な事項（承認対象リスト）

既存設計からは一意に決まらない以下の **4 点のみ** を明示的な決定対象とする。

| ID | 決定項目 | 推奨案 | 代替案 |
|----|----------|--------|--------|
| **D1** | `TuffCallHeader.magic` と wire opcode 番号体系（第 2.2 節） | `magic = 0x5455_4646 ("TUFF")`, 第 2.2 節のカテゴリ別番号 | 連番 `0..N` |
| **D2** | x86_64 の `TUFF-Call` 侵入機構 | **`syscall`/`sysret`**（高速・標準、`X64SyscallFrame` と一致） | 初期疎通のみ `int 0x80` |
| **D3** | `TUFF-Call` 入力フレームの受け渡し方式 | ユーザ空間に置いた `TuffCallHeader + Payload` のポインタをカーネル側へコピー（引数欠落ゼロ） | 小型操作のみレジスタ直渡し + 大型のみメモリ |
| **D4** | ユーザドメインの標準仮想アドレス配置（PE/DLL/スタック/TEB/PEB/TLS） | 固定領域ベース（例: PE `0x0000_0001_0000_0000`、DLL `0x0000_0002_0000_0000`、Stack `0x0000_7FFF_F000_0000`、TEB/TLS `0x0000_0003_0000_0000 + tid * 0x10000`） | 動的割り当て（ASLR 無効で決定的） |

---

## 6. 段階的実装順序（承認後）

1. `COSM-KERNEL/src/gdt.rs`: `user_code` / `user_data` / `TSS.RSP0` 追加（既存 QEMU 16 ケース回帰なし）
2. `COSM-KERNEL/src/interrupts.rs`: `CS & 3 == 3` 判定によるユーザ例外局所化フック追加
3. `COSM-KERNEL/src/memory/paging.rs`: 4 KiB ユーザページ map/protect/unmap とドメイン別 PML4 生成・解放
4. `TUFF-Call` ディスパッチャ（`CosmCallPayload` ↔ wire 往復）実装＋QEMU で CPL3 プローブ実行（正常 `TUFF-Call` / 不正アドレス `#PF` 隔離終了 / カーネル継続の 3 点を検証）
5. `rustnt/crates/pal` の `CosmTransport` 実装を実 `TUFF-Call` へ接続（全 5 段階テスト＋署名検証 16 ケースを維持）
