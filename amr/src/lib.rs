//! AMR and AMR-WB speech codecs, bit-exact with the 3GPP fixed-point reference.
//!
//! Frames are exchanged as a frame type plus the speech bits in the order of RFC 4867
//! (the "storage format" order, sensitivity-sorted per TS 26.101 / 26.201), packed
//! most significant bit first and padded with zeros to a whole byte.

pub mod nb;
pub mod wb;
