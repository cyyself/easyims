//! The EVS RTP payload format (TS 26.445 Annex A): compact (one frame, nothing else) and
//! header-full (an optional CMR byte, then a ToC byte per frame, then the frames). Only EVS
//! primary frames are taken; AMR-WB IO frames, which we never ask for, count as lost.

/// The bit rates of EVS primary frames, by frame type (TS 26.445 Table A.4); SID is 12.
const PRIMARY: [u32; 13] = [2800, 7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000, 2400];

/// Payload sizes in bits that are compact frames (A.2.1.3), and whether each is EVS primary
/// (else AMR-WB IO).
const PROTECTED: [(usize, bool); 22] = [
    (48, true), (56, true), (136, false), (144, true), (160, true), (184, false), (192, true), (256, false),
    (264, true), (288, false), (320, false), (328, true), (368, false), (400, false), (464, false), (480, false),
    (488, true), (640, true), (960, true), (1280, true), (1920, true), (2560, true),
];

/// The frames of a payload, in order: each one's bytes, or None for one we can't use (lost).
/// None for the whole payload if it isn't one at all.
pub fn frames(payload: &[u8], hf_only: bool) -> Option<Vec<Option<Vec<u8>>>> {
    let bits = payload.len() * 8;
    // A.2.1.3: 56 bits with the top bit set is a header-full AMR-WB IO SID, not a compact frame
    let io_sid = bits == 56 && payload[0] & 0x80 != 0;
    if !hf_only && !io_sid {
        if let Some((_, primary)) = PROTECTED.iter().find(|p| p.0 == bits) {
            return Some(vec![primary.then(|| payload.to_vec())]);
        }
    }
    let mut p = payload;
    if p.first()? & 0x80 != 0 {
        p = &p[1..]; // CMR
    }
    let mut tocs = vec![];
    loop {
        let toc = *p.first()?;
        if toc & 0x80 != 0 {
            return None; // a CMR where a ToC belongs
        }
        p = &p[1..];
        tocs.push(toc);
        if toc & 0x40 == 0 || tocs.len() > 16 {
            break;
        }
    }
    let mut out = vec![];
    for toc in tocs {
        let (io, ft) = (toc & 0x20 != 0, (toc & 0x0f) as usize);
        // speech lost (14) and no data (15) carry nothing; IO frames are sized by their own table
        let bits = match (io, ft) {
            (_, 14 | 15) => 0,
            (false, ft) => *PRIMARY.get(ft)? as usize / 50,
            (true, ft) => *[132usize, 177, 253, 285, 317, 365, 397, 461, 477, 40].get(ft)?,
        };
        let n = bits.div_ceil(8);
        let frame = p.get(..n)?;
        p = &p[n..];
        out.push((!io && bits > 0).then(|| frame.to_vec()));
    }
    Some(out)
}

/// A payload of one frame: compact, or header-full when the other side wants only that.
pub fn pack(frame: &[u8], hf_only: bool) -> Vec<u8> {
    if !hf_only {
        return frame.to_vec();
    }
    let rate = frame.len() as u32 * 8 * 50;
    let ft = PRIMARY.iter().position(|r| *r == rate).unwrap_or(15) as u8;
    let mut v = vec![ft];
    v.extend(frame);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_and_header_full() {
        // compact 13.2 (264 bits, 33 bytes), and SID (48 bits)
        let f: Vec<u8> = (0..33).collect();
        assert_eq!(frames(&f, false), Some(vec![Some(f.clone())]));
        assert_eq!(frames(&[1; 6], false), Some(vec![Some(vec![1; 6])]));
        // a compact AMR-WB IO frame (6.6: 136 bits): not ours, lost
        assert_eq!(frames(&[0; 17], false), Some(vec![None]));
        // header-full: CMR, two ToCs (13.2 then 24.4), the frames
        let g: Vec<u8> = (0..61).map(|x| x as u8 ^ 0x55).collect();
        let mut hf = vec![0x80 | 0x7f, 0x40 | 4, 6];
        hf.extend(&f);
        hf.extend(&g);
        assert_eq!(frames(&hf, false), Some(vec![Some(f.clone()), Some(g.clone())]));
        // one frame, header-full: what pack makes when asked, read back either way
        let p = pack(&f, true);
        assert_eq!((p[0], p.len()), (4, 34));
        assert_eq!(frames(&p, true), Some(vec![Some(f.clone())]));
        assert_eq!(frames(&p, false), Some(vec![Some(f.clone())]));
        assert_eq!(pack(&f, false), f);
        // NO_DATA, and nonsense
        assert_eq!(frames(&[15], true), Some(vec![None]));
        assert_eq!(frames(&[], false), None);
        assert_eq!(frames(&[0x40 | 4], true), None);
    }

    #[test]
    fn garbage() {
        let mut seed = 5u32;
        for _ in 0..20000 {
            let n = (seed >> 24) as usize % 70;
            let d: Vec<u8> = (0..n).map(|_| { seed = seed.wrapping_mul(1103515245).wrapping_add(12345); (seed >> 16) as u8 }).collect();
            let _ = frames(&d, false);
            let _ = frames(&d, true);
        }
    }
}
