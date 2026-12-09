//! A phone for tests. Written against the RFCs and 3GPP specs, and deliberately sharing no code
//! with the server: if both had the same bug, tests would pass and real phones would not.
#![allow(dead_code)]

pub mod call;
pub mod ike;
pub mod ims;
pub mod sim;
