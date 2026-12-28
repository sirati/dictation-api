//! Registry assembling all DDP 0.1 black-box conformance tests in RFC section order.

pub mod s02_types;
pub mod s03_transport;
pub mod s04_versioning;
pub mod s05_lifecycle;
pub mod s05_security_levels;
pub mod s06_consumer;
pub mod s07_provider;
pub mod s08_09_security;

use crate::harness::TestCase;

pub fn all_tests() -> Vec<TestCase> {
    let mut out = Vec::new();
    out.extend(s02_types::tests());
    out.extend(s03_transport::tests());
    out.extend(s04_versioning::tests());
    out.extend(s05_lifecycle::tests());
    out.extend(s05_security_levels::tests());
    out.extend(s06_consumer::tests());
    out.extend(s07_provider::tests());
    out.extend(s08_09_security::tests());
    out
}
