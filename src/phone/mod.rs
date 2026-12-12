//! A Wi-Fi Calling phone with a virtual SIM, for the `easyims-phone` program. Like the server,
//! a state machine: datagrams and time in, datagrams and events out. It reuses the server's
//! parsers and crypto; the test phone in `tests/ue/` shares nothing with either.

pub mod ike;
pub mod net;
pub mod sdp;
pub mod sim;
pub mod sms;
pub mod rtp;
pub mod evs_rtp;
pub mod video;
pub mod engine;
pub mod runner;
pub mod settings;
