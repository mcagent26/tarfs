//! Fault injection utilities for chaos and disaster recovery E2E tests.

/// Fault injection targets (expanded in the Chaos & Disaster Recovery test package).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    UpperScan,
    TarWrite,
    IndexSeal,
    HeadPublish,
}
