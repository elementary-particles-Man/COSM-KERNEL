//! Heap-free boot timing. Recording never changes boot order or emits serial I/O.
use core::arch::asm;

pub const TRACE_CAPACITY: usize = 64;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Marker {
    PostComplete,
    UefiLoaderEntry,
    AuthMachineBegin,
    AuthMachineEnd,
    AuthHumanWaitBegin,
    AuthHumanWaitEnd,
    KernelLoadBegin,
    KernelLoadEnd,
    KernelEntry,
    ExitBootServicesBegin,
    ExitBootServicesEnd,
    BootInfoReady,
    FrameAllocatorBegin,
    FrameAllocatorEnd,
    PagingBegin,
    PagingEnd,
    HeapBegin,
    HeapEnd,
    CpuFeaturesReady,
    SimdPolicyReady,
    SmpReady,
    KernelAuthorityReady,
    KernelRuntimeReady,
    CosmBoxReady,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MarkerState {
    NotImplemented,
    NotMeasured,
    Observed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceRecord {
    pub marker: Marker,
    pub state: MarkerState,
    pub tsc: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TscInfo {
    pub supported: bool,
    pub invariant: bool,
    /// `None` means firmware/CPUID did not expose a usable frequency.
    pub precision_hz: Option<u64>,
    pub measurement_overhead: TimestampOverhead,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimestampOverhead {
    pub samples: u8,
    pub min_tsc: u64,
    pub max_tsc: u64,
    pub representative_tsc: u64,
}
pub struct BootTrace {
    records: [TraceRecord; TRACE_CAPACITY],
    len: usize,
    pub tsc: TscInfo,
}
impl BootTrace {
    pub const fn new(tsc: TscInfo) -> Self {
        Self {
            records: [TraceRecord {
                marker: Marker::PostComplete,
                state: MarkerState::NotMeasured,
                tsc: 0,
            }; TRACE_CAPACITY],
            len: 0,
            tsc,
        }
    }
    pub fn mark(&mut self, marker: Marker) {
        if self.len < TRACE_CAPACITY {
            self.records[self.len] = TraceRecord {
                marker,
                state: MarkerState::Observed,
                tsc: timestamp(),
            };
            self.len += 1;
        }
    }
    pub fn records(&self) -> &[TraceRecord] {
        &self.records[..self.len]
    }
    pub fn state(&self, marker: Marker) -> MarkerState {
        if self.records().iter().any(|record| record.marker == marker) {
            MarkerState::Observed
        } else if matches!(
            marker,
            Marker::AuthMachineBegin
                | Marker::AuthMachineEnd
                | Marker::AuthHumanWaitBegin
                | Marker::AuthHumanWaitEnd
                | Marker::CosmBoxReady
        ) {
            MarkerState::NotImplemented
        } else {
            MarkerState::NotMeasured
        }
    }
    pub const fn len(&self) -> usize {
        self.len
    }
}

#[cfg(target_arch = "x86_64")]
pub fn detect_tsc() -> TscInfo {
    let max_basic = core::arch::x86_64::__cpuid(0).eax;
    let max_extended = core::arch::x86_64::__cpuid(0x8000_0000).eax;
    let leaf1_edx = if max_basic >= 1 {
        core::arch::x86_64::__cpuid(1).edx
    } else {
        0
    };
    let ext7_edx = if max_extended >= 0x8000_0007 {
        core::arch::x86_64::__cpuid(0x8000_0007).edx
    } else {
        0
    };
    let precision_hz = if max_basic >= 0x15 {
        let leaf15 = core::arch::x86_64::__cpuid(0x15);
        usable_leaf15_frequency(leaf15.eax, leaf15.ebx, leaf15.ecx)
    } else {
        None
    }
    .or_else(|| {
        if max_basic >= 0x16 {
            let leaf16 = core::arch::x86_64::__cpuid(0x16);
            usable_leaf16_frequency(leaf16.eax)
        } else {
            None
        }
    });
    TscInfo {
        supported: leaf1_edx & (1 << 4) != 0,
        invariant: ext7_edx & (1 << 8) != 0,
        precision_hz,
        measurement_overhead: measure_timestamp_overhead(),
    }
}
#[cfg(not(target_arch = "x86_64"))]
pub const fn detect_tsc() -> TscInfo {
    TscInfo {
        supported: false,
        invariant: false,
        precision_hz: None,
        measurement_overhead: TimestampOverhead::unknown(),
    }
}
impl TimestampOverhead {
    const fn unknown() -> Self {
        Self {
            samples: 0,
            min_tsc: 0,
            max_tsc: 0,
            representative_tsc: 0,
        }
    }
}
fn usable_leaf15_frequency(denominator: u32, numerator: u32, crystal_hz: u32) -> Option<u64> {
    if denominator == 0 || numerator == 0 || crystal_hz == 0 {
        return None;
    }
    (u64::from(crystal_hz))
        .checked_mul(u64::from(numerator))
        .map(|v| v / u64::from(denominator))
        .filter(|&v| v != 0)
}
fn usable_leaf16_frequency(base_mhz: u32) -> Option<u64> {
    u64::from(base_mhz)
        .checked_mul(1_000_000)
        .filter(|&v| v != 0)
}
#[inline(always)]
pub fn timestamp() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let lo: u32;
        let hi: u32;
        asm!("lfence; rdtsc; lfence", lateout("eax") lo, lateout("edx") hi, options(nomem, nostack, preserves_flags));
        ((hi as u64) << 32) | lo as u64
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}
fn measure_timestamp_overhead() -> TimestampOverhead {
    const SAMPLE_COUNT: u8 = 8;
    let mut min = u64::MAX;
    let mut max = 0;
    let mut total: u64 = 0;
    let mut index = 0;
    while index < SAMPLE_COUNT {
        let start = timestamp();
        let end = timestamp();
        let sample = end.saturating_sub(start);
        min = min.min(sample);
        max = max.max(sample);
        total = total.saturating_add(sample);
        index += 1;
    }
    TimestampOverhead {
        samples: SAMPLE_COUNT,
        min_tsc: min,
        max_tsc: max,
        representative_tsc: total / u64::from(SAMPLE_COUNT),
    }
}
pub static TRACE: spin::Mutex<BootTrace> = spin::Mutex::new(BootTrace::new(TscInfo {
    supported: false,
    invariant: false,
    precision_hz: None,
    measurement_overhead: TimestampOverhead::unknown(),
}));
pub fn mark(marker: Marker) {
    let mut trace = TRACE.lock();
    if trace.len() == 0 {
        trace.tsc = detect_tsc();
    }
    trace.mark(marker);
}

/// Emits one compact snapshot after the measured boot prefix. No output occurs
/// while timestamps are being captured.
pub fn dump_summary() {
    let trace = TRACE.lock();
    serial_println!(
        "TUFF-BOOT-TRACE: tsc={} invariant={} precision_hz={:?} overhead_samples={} overhead_min={} overhead_max={} overhead_repr={} records={}",
        trace.tsc.supported,
        trace.tsc.invariant,
        trace.tsc.precision_hz,
        trace.tsc.measurement_overhead.samples,
        trace.tsc.measurement_overhead.min_tsc,
        trace.tsc.measurement_overhead.max_tsc,
        trace.tsc.measurement_overhead.representative_tsc,
        trace.len()
    );
    for record in trace.records() {
        serial_println!(
            "TUFF-BOOT-TRACE: marker={:?} state={:?} tsc={}",
            record.marker,
            record.state,
            record.tsc
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_storage_and_order() {
        let mut t = BootTrace::new(TscInfo {
            supported: true,
            invariant: true,
            precision_hz: None,
            measurement_overhead: TimestampOverhead::unknown(),
        });
        t.mark(Marker::UefiLoaderEntry);
        t.mark(Marker::KernelEntry);
        assert_eq!(t.len(), 2);
        assert!(t.records()[1].tsc >= t.records()[0].tsc);
    }
    #[test]
    fn capability_is_separate_metadata() {
        let t = BootTrace::new(TscInfo {
            supported: false,
            invariant: false,
            precision_hz: Some(123),
            measurement_overhead: TimestampOverhead::unknown(),
        });
        assert!(!t.tsc.supported);
        assert_eq!(t.tsc.precision_hz, Some(123));
    }

    #[test]
    fn cpuid_frequency_decoding_rejects_unknown_and_decodes_both_leaves() {
        assert_eq!(usable_leaf15_frequency(0, 2, 24_000_000), None);
        assert_eq!(
            usable_leaf15_frequency(1, 100, 24_000_000),
            Some(2_400_000_000)
        );
        assert_eq!(usable_leaf16_frequency(3_600), Some(3_600_000_000));
        assert_eq!(usable_leaf16_frequency(0), None);
    }
}
