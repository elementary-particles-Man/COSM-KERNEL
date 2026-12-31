use super::{
    AuditEventKind, Completion, ObjectCheckResult, ObjectOpenMode, Pal, RequestKey, ResourceRef,
    StoreCommitResult, SubjectRef, UserRange, VmProtection,
};
use rustnt_abi::{NtStatus, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS};

pub const COSM_CALL_FRAME_VERSION: u16 = 1;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CosmOp {
    DomainCreate,
    DomainDestroy,
    TaskCreate,
    VmReserve,
    VmMap,
    VmProtect,
    VmUnmap,
    WaitArm,
    WaitWake,
    ObjectOpen,
    ObjectCheck,
    IoSubmit,
    IoCancel,
    IoQuery,
    StoreCommit,
    RevokeBarrier,
    AuditEmit,
    QueryAuthorityEpoch,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CosmCallPayload {
    DomainCreate {
        quota_pages: u64,
    },
    DomainDestroy {
        domain: ResourceRef,
    },
    TaskCreate {
        domain: ResourceRef,
    },
    VmReserve {
        domain: ResourceRef,
        range: UserRange,
    },
    VmMap {
        domain: ResourceRef,
        range: UserRange,
        prot: VmProtection,
    },
    VmProtect {
        domain: ResourceRef,
        range: UserRange,
        prot: VmProtection,
    },
    VmUnmap {
        domain: ResourceRef,
        range: UserRange,
    },
    WaitArm {
        task: ResourceRef,
        wait_seq: u64,
        deadline_ns: Option<u64>,
    },
    WaitWake {
        task: ResourceRef,
        wait_seq: u64,
        status: NtStatus,
    },
    ObjectOpen {
        namespace_hash: u64,
        subject: SubjectRef,
        mode: ObjectOpenMode,
    },
    IoSubmit {
        key: RequestKey,
        target: ResourceRef,
        offset: u64,
        len: u64,
        is_write: bool,
    },
    IoCancel {
        key: RequestKey,
    },
    StoreCommit {
        key: RequestKey,
        data_id: u64,
        expected_gen: u64,
    },
    RevokeBarrier {
        authority_epoch: u64,
    },
    AuditEmit {
        key: RequestKey,
        kind: AuditEventKind,
        status: NtStatus,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CosmCallFrame {
    pub version: u16,
    pub op: CosmOp,
    pub boot_epoch: u64,
    pub domain_epoch: u64,
    pub seq: u64,
    pub payload: CosmCallPayload,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CosmCallReply {
    pub status: NtStatus,
    pub val0: u64,
    pub val1: u64,
}

pub trait CosmTransport {
    fn invoke(&mut self, frame: CosmCallFrame) -> Result<CosmCallReply, NtStatus>;
    fn authority_epoch(&self) -> u64;

    /// Read-only object access query; defaults fail-closed.
    fn object_check(
        &self,
        _namespace_hash: u64,
        _subject: SubjectRef,
        _mode: ObjectOpenMode,
    ) -> ObjectCheckResult {
        ObjectCheckResult::Denied
    }

    /// Read-only completion query; defaults to `None` (never fakes completion).
    fn io_query(&self, _key: RequestKey) -> Option<Completion> {
        None
    }
}

pub struct UnconnectedCosmTransport;

impl CosmTransport for UnconnectedCosmTransport {
    fn invoke(&mut self, _frame: CosmCallFrame) -> Result<CosmCallReply, NtStatus> {
        Err(STATUS_NOT_IMPLEMENTED)
    }

    fn authority_epoch(&self) -> u64 {
        0
    }
}

pub struct CosmPalAdapter<T: CosmTransport> {
    pub transport: T,
    pub boot_epoch: u64,
    pub domain_epoch: u64,
    seq: u64,
}

impl<T: CosmTransport> CosmPalAdapter<T> {
    pub fn new(transport: T, boot_epoch: u64, domain_epoch: u64) -> Self {
        Self {
            transport,
            boot_epoch,
            domain_epoch,
            seq: 0,
        }
    }

    fn next_frame(&mut self, op: CosmOp, payload: CosmCallPayload) -> CosmCallFrame {
        self.seq += 1;
        CosmCallFrame {
            version: COSM_CALL_FRAME_VERSION,
            op,
            boot_epoch: self.boot_epoch,
            domain_epoch: self.domain_epoch,
            seq: self.seq,
            payload,
        }
    }

    fn invoke(&mut self, frame: CosmCallFrame) -> Result<CosmCallReply, NtStatus> {
        let reply = self.transport.invoke(frame)?;
        if reply.status != STATUS_SUCCESS {
            return Err(reply.status);
        }
        Ok(reply)
    }
}

impl<T: CosmTransport> Pal for CosmPalAdapter<T> {
    fn domain_create(&mut self, quota_pages: u64) -> Result<ResourceRef, NtStatus> {
        let frame = self.next_frame(
            CosmOp::DomainCreate,
            CosmCallPayload::DomainCreate { quota_pages },
        );
        let reply = self.invoke(frame)?;
        Ok(ResourceRef {
            slot: reply.val0,
            generation: reply.val1,
        })
    }

    fn domain_destroy(&mut self, domain: ResourceRef) -> Result<(), NtStatus> {
        let frame = self.next_frame(
            CosmOp::DomainDestroy,
            CosmCallPayload::DomainDestroy { domain },
        );
        self.invoke(frame)?;
        Ok(())
    }

    fn task_create(&mut self, domain: ResourceRef) -> Result<ResourceRef, NtStatus> {
        let frame = self.next_frame(CosmOp::TaskCreate, CosmCallPayload::TaskCreate { domain });
        let reply = self.invoke(frame)?;
        Ok(ResourceRef {
            slot: reply.val0,
            generation: reply.val1,
        })
    }

    fn vm_reserve(&mut self, domain: ResourceRef, range: UserRange) -> Result<(), NtStatus> {
        let frame = self.next_frame(
            CosmOp::VmReserve,
            CosmCallPayload::VmReserve { domain, range },
        );
        self.invoke(frame)?;
        Ok(())
    }

    fn vm_map(
        &mut self,
        domain: ResourceRef,
        range: UserRange,
        prot: VmProtection,
    ) -> Result<(), NtStatus> {
        let frame = self.next_frame(
            CosmOp::VmMap,
            CosmCallPayload::VmMap {
                domain,
                range,
                prot,
            },
        );
        self.invoke(frame)?;
        Ok(())
    }

    fn vm_protect(
        &mut self,
        domain: ResourceRef,
        range: UserRange,
        prot: VmProtection,
    ) -> Result<(), NtStatus> {
        let frame = self.next_frame(
            CosmOp::VmProtect,
            CosmCallPayload::VmProtect {
                domain,
                range,
                prot,
            },
        );
        self.invoke(frame)?;
        Ok(())
    }

    fn vm_unmap(&mut self, domain: ResourceRef, range: UserRange) -> Result<(), NtStatus> {
        let frame = self.next_frame(CosmOp::VmUnmap, CosmCallPayload::VmUnmap { domain, range });
        self.invoke(frame)?;
        Ok(())
    }

    fn wait_arm(
        &mut self,
        task: ResourceRef,
        wait_seq: u64,
        deadline_ns: Option<u64>,
    ) -> Result<(), NtStatus> {
        let frame = self.next_frame(
            CosmOp::WaitArm,
            CosmCallPayload::WaitArm {
                task,
                wait_seq,
                deadline_ns,
            },
        );
        self.invoke(frame)?;
        Ok(())
    }

    fn wait_wake(
        &mut self,
        task: ResourceRef,
        wait_seq: u64,
        status: NtStatus,
    ) -> Result<bool, NtStatus> {
        let frame = self.next_frame(
            CosmOp::WaitWake,
            CosmCallPayload::WaitWake {
                task,
                wait_seq,
                status,
            },
        );
        let reply = self.invoke(frame)?;
        Ok(reply.val0 != 0)
    }

    fn object_open(
        &mut self,
        namespace_hash: u64,
        subject: SubjectRef,
        mode: ObjectOpenMode,
    ) -> Result<ResourceRef, ObjectCheckResult> {
        let frame = self.next_frame(
            CosmOp::ObjectOpen,
            CosmCallPayload::ObjectOpen {
                namespace_hash,
                subject,
                mode,
            },
        );
        match self.transport.invoke(frame) {
            Ok(reply) if reply.status == STATUS_SUCCESS => Ok(ResourceRef {
                slot: reply.val0,
                generation: reply.val1,
            }),
            _ => Err(ObjectCheckResult::Denied),
        }
    }

    fn object_check(
        &self,
        namespace_hash: u64,
        subject: SubjectRef,
        mode: ObjectOpenMode,
    ) -> ObjectCheckResult {
        self.transport.object_check(namespace_hash, subject, mode)
    }

    fn io_submit(
        &mut self,
        key: RequestKey,
        target: ResourceRef,
        offset: u64,
        len: u64,
        is_write: bool,
    ) -> Result<(), NtStatus> {
        let frame = self.next_frame(
            CosmOp::IoSubmit,
            CosmCallPayload::IoSubmit {
                key,
                target,
                offset,
                len,
                is_write,
            },
        );
        self.invoke(frame)?;
        Ok(())
    }

    fn io_cancel(&mut self, key: RequestKey) -> Result<bool, NtStatus> {
        let frame = self.next_frame(CosmOp::IoCancel, CosmCallPayload::IoCancel { key });
        let reply = self.invoke(frame)?;
        Ok(reply.val0 != 0)
    }

    fn io_query(&self, key: RequestKey) -> Option<Completion> {
        self.transport.io_query(key)
    }

    fn store_commit(
        &mut self,
        key: RequestKey,
        data_id: u64,
        expected_gen: u64,
    ) -> Result<StoreCommitResult, NtStatus> {
        let frame = self.next_frame(
            CosmOp::StoreCommit,
            CosmCallPayload::StoreCommit {
                key,
                data_id,
                expected_gen,
            },
        );
        let reply = self.invoke(frame)?;
        Ok(StoreCommitResult {
            new_generation: reply.val0,
            committed: reply.val1 != 0,
        })
    }

    fn revoke_barrier(&mut self, authority_epoch: u64) -> Result<(), NtStatus> {
        let frame = self.next_frame(
            CosmOp::RevokeBarrier,
            CosmCallPayload::RevokeBarrier { authority_epoch },
        );
        self.invoke(frame)?;
        Ok(())
    }

    fn audit_emit(
        &mut self,
        key: RequestKey,
        kind: AuditEventKind,
        status: NtStatus,
    ) -> Result<u64, NtStatus> {
        let frame = self.next_frame(
            CosmOp::AuditEmit,
            CosmCallPayload::AuditEmit { key, kind, status },
        );
        let reply = self.invoke(frame)?;
        Ok(reply.val0)
    }

    fn current_authority_epoch(&self) -> u64 {
        self.transport.authority_epoch()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AuditEventKind, Completion, CosmCallFrame, CosmCallPayload, CosmCallReply, CosmOp,
        CosmPalAdapter, CosmTransport, ObjectCheckResult, ObjectOpenMode, Pal, RequestKey,
        ResourceRef, SubjectRef, UnconnectedCosmTransport, UserRange, VmProtection,
        COSM_CALL_FRAME_VERSION,
    };
    use alloc::vec::Vec;
    use rustnt_abi::{NtStatus, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS};

    struct MockTransport {
        frames: Vec<CosmCallFrame>,
        reply: CosmCallReply,
        epoch: u64,
        check_result: ObjectCheckResult,
        completion: Option<Completion>,
    }

    impl MockTransport {
        fn new() -> Self {
            Self {
                frames: Vec::new(),
                reply: CosmCallReply {
                    status: STATUS_SUCCESS,
                    val0: 42,
                    val1: 7,
                },
                epoch: 9,
                check_result: ObjectCheckResult::Denied,
                completion: None,
            }
        }
    }

    impl CosmTransport for MockTransport {
        fn invoke(&mut self, frame: CosmCallFrame) -> Result<CosmCallReply, NtStatus> {
            self.frames.push(frame);
            Ok(self.reply)
        }
        fn authority_epoch(&self) -> u64 {
            self.epoch
        }
        fn object_check(
            &self,
            _namespace_hash: u64,
            _subject: SubjectRef,
            _mode: ObjectOpenMode,
        ) -> ObjectCheckResult {
            self.check_result
        }
        fn io_query(&self, key: RequestKey) -> Option<Completion> {
            self.completion.filter(|c| c.key == key)
        }
    }

    #[test]
    fn unconnected_transport_never_fakes_success() {
        let mut transport = UnconnectedCosmTransport;
        let frame = CosmCallFrame {
            version: COSM_CALL_FRAME_VERSION,
            op: CosmOp::DomainCreate,
            boot_epoch: 1,
            domain_epoch: 2,
            seq: 1,
            payload: CosmCallPayload::DomainCreate { quota_pages: 16 },
        };
        assert_eq!(transport.invoke(frame), Err(STATUS_NOT_IMPLEMENTED));
        assert_eq!(transport.authority_epoch(), 0);

        let mut adapter = CosmPalAdapter::new(UnconnectedCosmTransport, 1, 2);
        let subject = SubjectRef {
            task: ResourceRef {
                slot: 1,
                generation: 1,
            },
            exec_epoch: 1,
        };
        let key = RequestKey {
            boot_epoch: 1,
            domain_epoch: 2,
            seq: 3,
        };
        assert_eq!(adapter.current_authority_epoch(), 0);
        assert_eq!(adapter.domain_create(16), Err(STATUS_NOT_IMPLEMENTED));
        assert_eq!(
            adapter.object_check(123, subject, ObjectOpenMode::Read),
            ObjectCheckResult::Denied
        );
        assert_eq!(adapter.io_query(key), None);
    }

    #[test]
    fn adapter_preserves_all_arguments_without_loss() {
        let mut adapter = CosmPalAdapter::new(MockTransport::new(), 11, 22);
        let domain = adapter.domain_create(64).unwrap();
        assert_eq!(
            domain,
            ResourceRef {
                slot: 42,
                generation: 7
            }
        );

        let range = UserRange {
            addr: 0x0000_0001_0000_1000,
            len: 0x0000_0000_0000_3000,
        };
        adapter.vm_reserve(domain, range).unwrap();
        adapter
            .vm_map(domain, range, VmProtection::ExecuteRead)
            .unwrap();
        adapter
            .vm_protect(domain, range, VmProtection::ReadWrite)
            .unwrap();
        adapter.vm_unmap(domain, range).unwrap();

        let subject = SubjectRef {
            task: ResourceRef {
                slot: 5,
                generation: 99,
            },
            exec_epoch: 0xDEAD_BEEF,
        };
        adapter
            .object_open(0x1234_5678, subject, ObjectOpenMode::ReadWrite)
            .unwrap();

        let key = RequestKey {
            boot_epoch: 11,
            domain_epoch: 22,
            seq: 777,
        };
        let target = ResourceRef {
            slot: 8,
            generation: 0xABCD_0001,
        };
        adapter.io_submit(key, target, 4096, u64::MAX, true).unwrap();
        adapter
            .audit_emit(key, AuditEventKind::StoreCommit, STATUS_SUCCESS)
            .unwrap();

        assert_eq!(adapter.transport.frames.len(), 8);
        assert!(adapter
            .transport
            .frames
            .iter()
            .all(|f| f.version == COSM_CALL_FRAME_VERSION));
        assert_eq!(
            adapter.transport.frames[2].payload,
            CosmCallPayload::VmMap {
                domain,
                range,
                prot: VmProtection::ExecuteRead,
            }
        );
        assert_eq!(
            adapter.transport.frames[3].payload,
            CosmCallPayload::VmProtect {
                domain,
                range,
                prot: VmProtection::ReadWrite,
            }
        );
        assert_eq!(
            adapter.transport.frames[5].payload,
            CosmCallPayload::ObjectOpen {
                namespace_hash: 0x1234_5678,
                subject,
                mode: ObjectOpenMode::ReadWrite,
            }
        );
        assert_eq!(
            adapter.transport.frames[6].payload,
            CosmCallPayload::IoSubmit {
                key,
                target,
                offset: 4096,
                len: u64::MAX,
                is_write: true,
            }
        );
        assert_eq!(adapter.current_authority_epoch(), 9);
    }

    #[test]
    fn adapter_forwards_object_check_and_io_query_with_key_match() {
        let key = RequestKey {
            boot_epoch: 1,
            domain_epoch: 2,
            seq: 3,
        };
        let stale_key = RequestKey {
            boot_epoch: 1,
            domain_epoch: 2,
            seq: 4,
        };
        let comp = Completion {
            key,
            status: STATUS_SUCCESS,
            information: 128,
        };
        let mut transport = MockTransport::new();
        transport.check_result = ObjectCheckResult::Allowed;
        transport.completion = Some(comp);
        let adapter = CosmPalAdapter::new(transport, 1, 2);

        let subject = SubjectRef {
            task: ResourceRef {
                slot: 1,
                generation: 1,
            },
            exec_epoch: 1,
        };
        assert_eq!(
            adapter.object_check(123, subject, ObjectOpenMode::Read),
            ObjectCheckResult::Allowed
        );
        assert_eq!(adapter.io_query(key), Some(comp));
        assert_eq!(adapter.io_query(stale_key), None);
    }
}
