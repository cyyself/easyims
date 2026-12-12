//! For checking against 3GPP's EVS_cod and EVS_dec: encodes raw 16-bit PCM with this crate and
//! decodes the result again, writing each frame's bytes and the decoded sound.
//!
//!   compare FS RATE BW IN.pcm FRAMES.out DECODED.pcm     (BW: nb, wb, swb or fb)

use evs::{Bandwidth, Decoder, Encoder};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [fs, rate, bw, input, frames, decoded] = &a[..] else {
        eprintln!("compare FS RATE BW IN.pcm FRAMES.out DECODED.pcm");
        std::process::exit(2);
    };
    let (fs, rate): (u32, u32) = (fs.parse().unwrap(), rate.parse().unwrap());
    let bw = match bw.as_str() {
        "nb" => Bandwidth::Nb,
        "wb" => Bandwidth::Wb,
        "swb" => Bandwidth::Swb,
        _ => Bandwidth::Fb,
    };
    let pcm: Vec<i16> = std::fs::read(input).unwrap().chunks_exact(2).map(|b| i16::from_le_bytes([b[0], b[1]])).collect();
    let n = fs as usize / 50;
    let mut e = Encoder::new(fs, rate, bw, false).unwrap();
    let mut d = Decoder::new(fs).unwrap();
    let (mut out_frames, mut out_pcm) = (vec![], vec![]);
    for f in pcm.chunks_exact(n) {
        let (bytes, bits) = e.encode(f);
        out_frames.extend(&bytes);
        let mut o = vec![0i16; n];
        d.decode(Some((&bytes, bits)), &mut o);
        out_pcm.extend(o.iter().flat_map(|s| s.to_le_bytes()));
    }
    std::fs::write(frames, out_frames).unwrap();
    std::fs::write(decoded, out_pcm).unwrap();
}
