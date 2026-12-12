//! The EVS speech codec (3GPP TS 26.441 and on), from 3GPP's own reference C code, compiled from a
//! copy fetched by fetch.sh (see build.rs). One frame is 20 ms; its bits are the RTP payload's
//! (TS 26.445 A.2.1, the compact format), most significant bit first.
//!
//! Without 3GPP's code this crate is empty: then it may only be built for its own sake (as a
//! workspace member, by `cargo build --workspace`), never for easyims-phone's `evs` feature.

#[cfg(evs_code)]
mod codec;
#[cfg(evs_code)]
pub use codec::*;

#[cfg(not(evs_code))]
const _: () = assert!(
    option_env!("CARGO_PRIMARY_PACKAGE").is_some(),
    "EVS needs 3GPP's reference code, which easyims doesn't include: run evs/fetch.sh, or set EVS_SRC"
);
