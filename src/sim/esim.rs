//! eSIM profiles: a GSMA TS.48 test profile (a TCA "eUICC Profile Package", DER) filled in
//! for one of our SIMs, to load onto an SM-DP+.
//!
//! As published, the test profile gives the ISIM an identity of its own (IMSI
//! 001010123456789, domain test.3gpp.com) and the 3GPP test algorithm with a fixed key, so a
//! phone that took only a new IMSI and keys still registers to IMS as someone else. This sets
//! the IMSI, the ICCID and Milenage with the SIM's Ki and OPc, and either takes the ISIM out
//! (the phone then makes its IMS identities from the IMSI) or gives it the same keys and
//! identities made of the IMSI.
//!
//! The package is a list of profile elements (PEs), each a tagged ASN.1 SEQUENCE. We edit
//! it as a tree of TLVs: the parts we change are found by their context tags, which the
//! TCA's ASN.1 (AUTOMATIC TAGS) numbers in order of declaration.

use crate::base::util::unhex;

/// What goes into the profile.
pub struct Profile<'a> {
    pub imsi: &'a str,
    /// 18 to 20 digits.
    pub iccid: &'a str,
    /// In hex.
    pub ki: &'a str,
    pub opc: &'a str,
    pub mnc_len: usize,
    /// The IMS home domain, such as ims.mnc001.mcc001.3gppnetwork.org.
    pub domain: &'a str,
    /// Keep the ISIM, with identities of its own. Without it, a phone makes them from the IMSI.
    pub isim: bool,
}

/// What changed, for the user to check. No keys.
#[derive(Debug, PartialEq)]
pub struct Summary {
    pub impi: String,
    pub impu: String,
    /// AKA parameter elements set to Milenage: one for the USIM, one for an ISIM with keys of its own.
    pub keys: usize,
    pub isim: bool,
}

// ProfileElement CHOICE
const HEADER: u8 = 0xa0;
const AKA: u8 = 0xa4;
const MF: u8 = 0xb0;
const USIM: u8 = 0xb3;
const ISIM: u8 = 0xb5;
const OPT_ISIM: u8 = 0xb6;
const PIN_CODES: u8 = 0xa2;
const RFM: u8 = 0xa7;
/// The start of the ISIM's AID (3GPP's RID, then 1004).
const ISIM_AID: [u8; 7] = [0xa0, 0, 0, 0, 0x87, 0x10, 0x04];
// in PE-MF
const EF_ICCID: u8 = 0xa4;
const EF_DIR: u8 = 0xa5;
// in PE-USIM
const EF_IMSI: u8 = 0xa3;
const EF_ACC: u8 = 0xb2;
const USIM_AD: u8 = 0xb5;
// in PE-ISIM
const EF_IMPI: u8 = 0xa3;
const EF_IMPU: u8 = 0xa4;
const EF_DOMAIN: u8 = 0xa5;
const ISIM_AD: u8 = 0xa7;
// File: SEQUENCE OF CHOICE
const FCP: u8 = 0xa1;
const FILL_OFFSET: u8 = 0x82;
const FILL_CONTENT: u8 = 0x83;
// in Fcp
const FILE_DESCRIPTOR: u8 = 0x82;
const EF_FILE_SIZE: u8 = 0x80;
// in ProfileHeader
const PROFILE_TYPE: u8 = 0x82;
const ICCID: u8 = 0x83;
const SERVICES: u8 = 0xa5;
const MILENAGE: u8 = 0x84;
const ISIM_SERVICE: u8 = 0x82;
const TEST_ALGORITHM: u8 = 0x91;

#[derive(Clone, Debug, PartialEq)]
struct Tlv {
    tag: Vec<u8>,
    body: Body,
}

#[derive(Clone, Debug, PartialEq)]
enum Body {
    Prim(Vec<u8>),
    Cons(Vec<Tlv>),
}

fn parse(mut b: &[u8], depth: usize) -> Result<Vec<Tlv>, String> {
    if depth > 16 {
        return Err("nested too deep".into());
    }
    let mut out = Vec::new();
    while !b.is_empty() {
        let (t, used) = parse_one(b, depth)?;
        out.push(t);
        b = &b[used..];
    }
    Ok(out)
}

fn parse_one(b: &[u8], depth: usize) -> Result<(Tlv, usize), String> {
    let bad = || "not a profile package (bad DER)".to_string();
    let mut i = 1;
    if b.first().ok_or_else(bad)? & 0x1f == 0x1f {
        while *b.get(i).ok_or_else(bad)? & 0x80 != 0 {
            i += 1;
            if i > 4 {
                return Err(bad());
            }
        }
        i += 1;
    }
    let tag = b[..i].to_vec();
    let first = *b.get(i).ok_or_else(bad)?;
    i += 1;
    let len = match first {
        l if l < 0x80 => l as usize,
        0x81..=0x83 => {
            let n = (first & 0x7f) as usize;
            let l = b.get(i..i + n).ok_or_else(bad)?.iter().fold(0, |a, x| a << 8 | *x as usize);
            i += n;
            l
        }
        _ => return Err(bad()),
    };
    let v = b.get(i..i + len).ok_or_else(bad)?;
    let body = if tag[0] & 0x20 != 0 { Body::Cons(parse(v, depth + 1)?) } else { Body::Prim(v.to_vec()) };
    Ok((Tlv { tag, body }, i + len))
}

fn encode(t: &Tlv, out: &mut Vec<u8>) {
    let v = match &t.body {
        Body::Prim(v) => v.clone(),
        Body::Cons(c) => {
            let mut v = Vec::new();
            c.iter().for_each(|c| encode(c, &mut v));
            v
        }
    };
    out.extend(&t.tag);
    match v.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n if n < 0x10000 => out.extend([0x82, (n >> 8) as u8, n as u8]),
        n => out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
    }
    out.extend(v);
}

fn prim(tag: u8, v: &[u8]) -> Tlv {
    Tlv { tag: vec![tag], body: Body::Prim(v.to_vec()) }
}

impl Tlv {
    fn kids(&mut self) -> Result<&mut Vec<Tlv>, String> {
        match &mut self.body {
            Body::Cons(c) => Ok(c),
            Body::Prim(_) => Err(format!("unexpected element {:02x?}", self.tag)),
        }
    }
    fn child(&mut self, tag: u8) -> Result<Option<&mut Tlv>, String> {
        Ok(self.kids()?.iter_mut().find(|k| k.tag == [tag]))
    }
    fn need(&mut self, tag: u8, what: &str) -> Result<&mut Tlv, String> {
        self.child(tag)?.ok_or(format!("the template has no {what}"))
    }
    fn value(&self) -> Option<&[u8]> {
        match &self.body {
            Body::Prim(v) => Some(v),
            Body::Cons(_) => None,
        }
    }
    /// Sets a primitive child, adding it before the first child whose tag is in `before`.
    fn set(&mut self, tag: u8, v: &[u8], before: &[u8]) -> Result<(), String> {
        let kids = self.kids()?;
        if let Some(k) = kids.iter_mut().find(|k| k.tag == [tag]) {
            k.body = Body::Prim(v.to_vec());
        } else {
            let at = kids.iter().position(|k| k.tag.len() == 1 && before.contains(&k.tag[0])).unwrap_or(kids.len());
            kids.insert(at, prim(tag, v));
        }
        Ok(())
    }
}

/// A File's content: replaces what the template wrote into it.
fn fill(file: &mut Tlv, content: &[u8]) -> Result<(), String> {
    let kids = file.kids()?;
    kids.retain(|k| k.tag == [FCP]);
    kids.push(prim(FILL_CONTENT, content));
    Ok(())
}

/// The content the template wrote at the start of a File.
fn content(file: &mut Tlv) -> Result<Vec<u8>, String> {
    let kids = file.kids()?;
    let start = kids.iter().take_while(|k| k.tag != [FILL_OFFSET]);
    Ok(start.filter(|k| k.tag == [FILL_CONTENT]).filter_map(|k| k.value()).flatten().copied().collect())
}

/// Makes a transparent EF at least `size` bytes long.
fn at_least(file: &mut Tlv, size: usize) -> Result<(), String> {
    let fcp = file.need(FCP, "file descriptor")?;
    let now = fcp.child(EF_FILE_SIZE)?.and_then(|s| s.value().map(|v| v.iter().fold(0, |a, x| a << 8 | *x as usize)));
    if now.is_some_and(|n| n >= size) {
        return Ok(());
    }
    let v: Vec<u8> = size.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
    // efFileSize comes after securityAttributesReferenced: before pinStatusTemplateDO, shortEFID, proprietaryEFInfo, linkPath
    fcp.set(EF_FILE_SIZE, &v, &[0xc6, 0x88, 0xa5, 0xc7])
}

/// The record length of a linear fixed EF.
fn record_len(file: &mut Tlv) -> Result<Option<usize>, String> {
    let fcp = file.need(FCP, "file descriptor")?;
    let d = fcp.child(FILE_DESCRIPTOR)?.and_then(|d| d.value().map(|v| v.to_vec()));
    Ok(d.filter(|d| d.len() >= 4).map(|d| (d[2] as usize) << 8 | d[3] as usize))
}

fn digits(s: &str, len: std::ops::RangeInclusive<usize>, what: &str) -> Result<Vec<u8>, String> {
    if !len.contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{what} must be {} to {} digits", len.start(), len.end()));
    }
    Ok(s.bytes().map(|b| b - b'0').collect())
}

/// EF-IMSI: length, then the digits after a parity nibble, low nibble first.
fn imsi_file(imsi: &[u8]) -> Vec<u8> {
    let mut n = vec![if imsi.len() % 2 == 1 { 9 } else { 1 }];
    n.extend(imsi);
    if n.len() % 2 == 1 {
        n.push(0xf);
    }
    let mut out = vec![(n.len() / 2) as u8];
    out.extend(n.chunks(2).map(|c| c[1] << 4 | c[0]));
    out.resize(9, 0xff);
    out
}

/// An NAI or URI as TS 31.103 stores it: tag 80, length, text.
fn uri(s: &str) -> Vec<u8> {
    let mut v = vec![0x80, s.len() as u8];
    v.extend(s.as_bytes());
    v
}

/// The content a File's elements write, from its start.
fn written(file: &mut Tlv) -> Result<Vec<u8>, String> {
    let (mut data, mut pos) = (vec![], 0usize);
    for k in file.kids()?.iter() {
        let v = k.value().unwrap_or(&[]);
        match k.tag[..] {
            [FILL_CONTENT] => {
                if data.len() < pos + v.len() {
                    data.resize(pos + v.len(), 0xff);
                }
                data[pos..pos + v.len()].copy_from_slice(v);
                pos += v.len();
            }
            [FILL_OFFSET] if v.len() <= 3 => pos += v.iter().fold(0, |a, x| a << 8 | *x as usize),
            [FILL_OFFSET] => return Err("a fill offset too big".into()),
            _ => {}
        }
    }
    Ok(data)
}

/// A record file's records, written again without the unwanted ones.
fn drop_records(file: &mut Tlv, unwanted: impl Fn(&[u8]) -> bool) -> Result<(), String> {
    let len = record_len(file)?.filter(|l| *l > 0).ok_or("expected a file of records")?;
    let data = written(file)?;
    let keep: Vec<&[u8]> = data.chunks(len).filter(|r| !unwanted(r)).collect();
    let kids = file.kids()?;
    kids.retain(|k| k.tag == [FCP]);
    for (i, r) in keep.iter().enumerate() {
        let used = r.len() - r.iter().rev().take_while(|b| **b == 0xff).count();
        if used > 0 {
            kids.push(prim(FILL_CONTENT, &r[..used]));
        }
        if i + 1 < keep.len() {
            // an INTEGER: a leading zero keeps it positive
            let gap = (len - used) as u16;
            let mut v: Vec<u8> = gap.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
            if v.first().is_none_or(|b| b & 0x80 != 0) {
                v.insert(0, 0);
            }
            kids.push(prim(FILL_OFFSET, &v));
        }
    }
    Ok(())
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Takes the ISIM out: its elements (and the PINs and keys that follow it, which are its own),
/// its line in EF-DIR, remote management of it, and the header's demand for it.
fn drop_isim(pes: &mut Vec<Tlv>) -> Result<(), String> {
    let at = pes.iter().position(|p| p.tag == [ISIM]).ok_or("the template has no ISIM")?;
    let mut end = at + 1;
    while pes.get(end).is_some_and(|p| matches!(p.tag[..], [OPT_ISIM] | [PIN_CODES] | [AKA])) {
        end += 1;
    }
    pes.drain(at..end);
    pes.retain(|p| {
        let mut b = Vec::new();
        encode(p, &mut b);
        !(p.tag == [RFM] && contains(&b, &ISIM_AID)) && p.tag != [OPT_ISIM]
    });
    pes[0].need(SERVICES, "service list")?.kids()?.retain(|s| s.tag != [ISIM_SERVICE]);
    for pe in pes.iter_mut().filter(|p| p.tag == [MF]) {
        if let Some(dir) = pe.child(EF_DIR)? {
            drop_records(dir, |r| contains(r, &ISIM_AID))?;
        }
    }
    Ok(())
}

/// A SIM as a profile package has it: what a phone needs to be that SIM.
#[derive(Debug, PartialEq)]
pub struct Card {
    pub imsi: String,
    pub iccid: String,
    /// In hex, lowercase.
    pub ki: String,
    pub opc: String,
    /// From the USIM's EF-AD, if it says.
    pub mnc_len: Option<usize>,
}

/// Reads a SIM out of a profile package (DER): its USIM's IMSI, and the Milenage keys of its
/// first AKA parameters, which are the USIM's.
pub fn read(der: &[u8]) -> Result<Card, String> {
    let mut pes = parse(der, 0)?;
    if pes.first().map(|p| &p.tag[..]) != Some(&[HEADER]) {
        return Err("not a profile package: it doesn't start with a header".into());
    }
    let nibbles = |b: &[u8], swap: bool| -> String {
        b.iter().flat_map(|x| if swap { [x & 15, x >> 4] } else { [x >> 4, x & 15] })
            .take_while(|d| *d < 10).map(|d| char::from(b'0' + d)).collect()
    };
    let iccid = pes[0].child(ICCID)?.and_then(|i| i.value().map(|v| nibbles(v, false))).unwrap_or_default();
    let usim = pes.iter_mut().find(|p| p.tag == [USIM]).ok_or("the profile has no USIM")?;
    let f = content(usim.need(EF_IMSI, "EF-IMSI")?)?;
    // length, then a parity nibble and the digits, low nibble first
    let n = *f.first().ok_or("EF-IMSI is empty")? as usize;
    let body = f.get(1..1 + n).ok_or("EF-IMSI is cut short")?;
    let imsi: String = nibbles(body, true).chars().skip(1).collect();
    if !(6..=15).contains(&imsi.len()) {
        return Err("EF-IMSI doesn't hold an IMSI".into());
    }
    let mnc_len = match usim.child(USIM_AD)? {
        Some(f) => content(f)?.get(3).map(|b| (b & 15) as usize).filter(|l| matches!(l, 2 | 3)),
        None => None,
    };
    let aka = pes.iter_mut().find(|p| p.tag == [AKA]).ok_or("the profile has no AKA parameters")?;
    let algo = aka.need(0xa1, "algorithm")?.child(0xa1)?.ok_or("the USIM's keys are mapped from elsewhere")?;
    let get = |algo: &mut Tlv, t: u8| -> Option<Vec<u8>> { algo.kids().ok()?.iter().find(|k| k.tag == [t])?.value().map(|v| v.to_vec()) };
    match get(algo, 0x80).as_deref() {
        Some([1]) => {}
        Some([2]) => return Err("the profile uses TUAK, and easyims knows only Milenage".into()),
        Some([3]) => return Err("the profile uses the 3GPP test algorithm, not Milenage: its keys aren't a SIM's".into()),
        _ => return Err("the profile's algorithm is unknown".into()),
    }
    let [ki, opc] = [0x82, 0x83].map(|t| get(algo, t).filter(|k| k.len() == 16));
    let (Some(ki), Some(opc)) = (ki, opc) else { return Err("the profile's Ki or OPc isn't 16 bytes".into()) };
    Ok(Card { imsi, iccid, ki: crate::base::util::hex(&ki), opc: crate::base::util::hex(&opc), mnc_len })
}

/// Fills in `template` (a TS.48 test profile package, DER) for `p`.
pub fn personalize(template: &[u8], p: &Profile) -> Result<(Vec<u8>, Summary), String> {
    let imsi = digits(p.imsi, 6..=15, "the IMSI")?;
    let mut iccid = digits(p.iccid, 18..=20, "the ICCID")?;
    iccid.resize(20, 0xf);
    let [ki, opc] = [p.ki, p.opc].map(|k| unhex(k).filter(|k| k.len() == 16));
    let (Some(ki), Some(opc)) = (ki, opc) else {
        return Err("this SIM has no Ki and OPc here (are its keys in Open5GS?)".into());
    };
    if !matches!(p.mnc_len, 2 | 3) || p.domain.is_empty() || p.domain.len() > 100 {
        return Err("bad MNC length or IMS domain".into());
    }
    let mut pes = parse(template, 0)?;
    if pes.first().map(|p| &p.tag[..]) != Some(&[HEADER]) {
        return Err("not a profile package: it doesn't start with a header".into());
    }
    if !p.isim {
        drop_isim(&mut pes)?;
    }
    let mut found = [false, !p.isim, false];

    let header = &mut pes[0];
    let packed: Vec<u8> = iccid.chunks(2).map(|c| c[0] << 4 | c[1]).collect();
    header.need(ICCID, "ICCID in its header")?.body = Body::Prim(packed);
    header.set(PROFILE_TYPE, b"easyims test SIM", &[ICCID])?;
    let services = header.need(SERVICES, "service list")?.kids()?;
    services.retain(|s| s.tag != [TEST_ALGORITHM]);
    if !services.iter().any(|s| s.tag == [MILENAGE]) {
        let at = services.iter().position(|s| s.tag[..] > [MILENAGE][..]).unwrap_or(services.len());
        services.insert(at, prim(MILENAGE, &[]));
    }

    let impi = format!("{}@{}", p.imsi, p.domain);
    let impu = format!("sip:{}@{}", p.imsi, p.domain);
    let mut keys = 0;
    for pe in &mut pes {
        match pe.tag[..] {
            [MF] => {
                let swapped: Vec<u8> = iccid.chunks(2).map(|c| c[1] << 4 | c[0]).collect();
                fill(pe.need(EF_ICCID, "EF-ICCID")?, &swapped)?;
            }
            [USIM] => {
                found[0] = true;
                fill(pe.need(EF_IMSI, "EF-IMSI")?, &imsi_file(&imsi))?;
                // access class: the last digit of the IMSI, as SIM vendors do
                let acc = 1u16 << imsi[imsi.len() - 1];
                if let Some(f) = pe.child(EF_ACC)? {
                    fill(f, &acc.to_be_bytes())?;
                }
                // normal operation (the test profile says type approval), and how long the MNC is
                if let Some(f) = pe.child(USIM_AD)? {
                    let mut ad = content(f)?;
                    ad.resize(ad.len().max(4), 0);
                    ad[0] = 0;
                    ad[3] = ad[3] & 0xf0 | p.mnc_len as u8;
                    fill(f, &ad)?;
                }
            }
            [ISIM] => {
                found[1] = true;
                let f = pe.need(EF_IMPI, "EF-IMPI")?;
                at_least(f, impi.len() + 2)?;
                fill(f, &uri(&impi))?;
                let f = pe.need(EF_DOMAIN, "EF-DOMAIN")?;
                at_least(f, p.domain.len() + 2)?;
                fill(f, &uri(p.domain))?;
                // one public identity; the test profile's other two are test.3gpp.com
                let f = pe.need(EF_IMPU, "EF-IMPU")?;
                if record_len(f)?.is_some_and(|l| l < impu.len() + 2) {
                    return Err("EF-IMPU's records are too short for the IMS identity".into());
                }
                fill(f, &uri(&impu))?;
                if let Some(f) = pe.child(ISIM_AD)? {
                    let mut ad = content(f)?;
                    ad.resize(ad.len().max(3), 0);
                    ad[0] = 0;
                    fill(f, &ad)?;
                }
            }
            [AKA] => {
                found[2] = true;
                // algoConfiguration, then algoParameter (not mappingParameter, which uses the USIM's)
                let Some(algo) = pe.need(0xa1, "algorithm")?.child(0xa1)? else { continue };
                algo.set(0x80, &[1], &[])?; // Milenage
                algo.set(0x81, &[0], &[0x82])?;
                algo.set(0x82, &ki, &[0x83])?;
                algo.set(0x83, &opc, &[0x84])?;
                keys += 1;
            }
            _ => {}
        }
    }
    if let Some(i) = found.iter().position(|f| !f) {
        return Err(format!("the template has no {}", ["USIM", "ISIM", "AKA parameters"][i]));
    }
    if keys == 0 {
        return Err("the template's AKA parameters all map to another application".into());
    }
    let mut out = Vec::new();
    pes.iter().for_each(|p| encode(p, &mut out));
    Ok((out, Summary { impi, impu, keys, isim: p.isim }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cons(tag: u8, kids: Vec<Tlv>) -> Tlv {
        Tlv { tag: vec![tag], body: Body::Cons(kids) }
    }
    fn file(fcp: Vec<Tlv>, content: &[u8]) -> Vec<Tlv> {
        vec![cons(FCP, fcp), prim(FILL_CONTENT, content)]
    }
    fn ef(tag: u8, fcp: Vec<Tlv>, content: &[u8]) -> Tlv {
        cons(tag, file(fcp, content))
    }
    fn aka(algo: Tlv) -> Tlv {
        cons(AKA, vec![cons(0xa0, vec![prim(0x81, &[11])]), cons(0xa1, vec![algo])])
    }
    fn test_algo() -> Tlv {
        cons(0xa1, vec![prim(0x80, &[3]), prim(0x81, &[2]), prim(0x82, &[7; 16]), prim(0x83, &[0; 16]), prim(0x84, &[0x40, 0, 0x20, 0x40, 0x60])])
    }

    /// Shaped like TS.48: the parts we change, as the GSMA's test profile has them.
    fn template() -> Vec<u8> {
        let header = cons(HEADER, vec![
            prim(0x80, &[2]), prim(0x81, &[3]), prim(PROFILE_TYPE, b"GSMA Generic eUICC Test Profile"),
            prim(ICCID, &[0x89, 0, 1, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x41]),
            cons(SERVICES, vec![prim(0x81, &[]), prim(0x82, &[]), prim(0x83, &[]), prim(TEST_ALGORITHM, &[]), prim(0x92, &[])]),
            cons(0xa6, vec![]),
        ]);
        let mf = cons(MF, vec![cons(0xa0, vec![]), prim(0x81, &[0x67, 0x2b]), ef(EF_ICCID, vec![prim(0x83, &[0x2f, 0xe2])], &[0x98, 0, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x14]),
            cons(EF_DIR, dir())]);
        let usim = cons(USIM, vec![
            cons(0xa0, vec![]),
            ef(EF_IMSI, vec![prim(0x83, &[0x6f, 0x07])], &[8, 9, 0x10, 0x10, 0x10, 0x32, 0x54, 0x06, 0x36]),
            ef(EF_ACC, vec![prim(0x83, &[0x6f, 0x78])], &[0, 1]),
            ef(USIM_AD, vec![prim(0x83, &[0x6f, 0xad])], &[0x80, 0, 0, 2]),
        ]);
        let mut impu = file(vec![prim(FILE_DESCRIPTOR, &[0x42, 0x21, 0, 0x40]), prim(0x83, &[0x6f, 0x04]), prim(EF_FILE_SIZE, &[0xc0])],
            &uri("sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org"));
        impu.extend([prim(FILL_OFFSET, &[9]), prim(FILL_CONTENT, &uri("sip:+11234567890@test.3gpp.com"))]);
        let small = |id: u8| vec![prim(FILE_DESCRIPTOR, &[0x41, 0x21]), prim(0x83, &[0x6f, id]), prim(0x8b, &[0x6f, 6, 1]), prim(EF_FILE_SIZE, &[0x20]),
            cons(0xa5, vec![prim(0x81, &[0])])];
        let isim = cons(ISIM, vec![
            cons(0xa0, vec![]),
            ef(EF_IMPI, small(2), &uri("001010123456789@test.3gpp.com")),
            cons(EF_IMPU, impu),
            cons(EF_DOMAIN, vec![cons(FCP, small(3))]),
            ef(0xa6, vec![], &[1, 0, 0, 0, 0, 0, 0]),
            ef(ISIM_AD, vec![], &[0x80, 0, 2]),
        ]);
        let end = cons(0xaa, vec![cons(0xa0, vec![])]);
        let mut out = Vec::new();
        let opt_isim = cons(OPT_ISIM, vec![cons(0xa0, vec![])]);
        let pin = cons(PIN_CODES, vec![cons(0xa0, vec![])]);
        let rfm = |aid: &[u8]| cons(RFM, vec![cons(0xa0, vec![]), prim(0x81, &[0xa0, 0, 0, 5, 0x59]), cons(0xa6, vec![prim(0x80, aid)])]);
        for pe in [header, mf, usim, aka(test_algo()), isim, opt_isim, pin, aka(test_algo()), rfm(&USIM_AID), rfm(&ISIM_AID_FULL), end] {
            encode(&pe, &mut out);
        }
        out
    }

    const USIM_AID: [u8; 12] = [0xa0, 0, 0, 0, 0x87, 0x10, 0x02, 0xff, 0x49, 0xff, 0x05, 0x89];
    const ISIM_AID_FULL: [u8; 12] = [0xa0, 0, 0, 0, 0x87, 0x10, 0x04, 0xff, 0x49, 0xff, 0x05, 0x89];
    const CSIM_AID: [u8; 16] = [0xa0, 0, 0, 3, 0x43, 0x10, 0x02, 0xf3, 0x10, 0xff, 0xff, 0x89, 0x02, 0, 0, 0xff];

    fn app(aid: &[u8], label: &[u8]) -> Vec<u8> {
        let inner = [&[0x4f, aid.len() as u8][..], aid, &[0x50, label.len() as u8], label].concat();
        [&[0x61, inner.len() as u8][..], &inner].concat()
    }

    /// EF-DIR as TS.48 writes it: records of 33 bytes, USIM, ISIM, CSIM.
    fn dir() -> Vec<Tlv> {
        let mut v = vec![cons(FCP, vec![prim(FILE_DESCRIPTOR, &[0x42, 0x21, 0, 0x21]), prim(0x83, &[0x2f, 0])])];
        for (i, a) in [app(&USIM_AID, b"USIM"), app(&ISIM_AID_FULL, b"ISIM"), app(&CSIM_AID, b"CSIM")].iter().enumerate() {
            if i > 0 {
                v.push(prim(FILL_OFFSET, &[(0x21 - [22, 22][i - 1]) as u8]));
            }
            v.push(prim(FILL_CONTENT, a));
        }
        v
    }

    fn profile() -> Profile<'static> {
        Profile {
            imsi: "001010000012345", iccid: "8900101000001234563",
            ki: "000102030405060708090a0b0c0d0e0f", opc: "101112131415161718191a1b1c1d1e1f",
            mnc_len: 2, domain: "ims.mnc001.mcc001.3gppnetwork.org", isim: true,
        }
    }

    fn file_content(pe: &mut Tlv, tag: u8) -> Vec<u8> {
        content(pe.child(tag).unwrap().unwrap()).unwrap()
    }

    #[test]
    fn fills_in_usim_and_isim() {
        let (out, sum) = personalize(&template(), &profile()).unwrap();
        assert_eq!(sum, Summary {
            impi: "001010000012345@ims.mnc001.mcc001.3gppnetwork.org".into(),
            impu: "sip:001010000012345@ims.mnc001.mcc001.3gppnetwork.org".into(),
            keys: 2,
            isim: true,
        });
        let mut pes = parse(&out, 0).unwrap();
        let h = &mut pes[0];
        assert_eq!(h.child(ICCID).unwrap().unwrap().value().unwrap(), [0x89, 0, 0x10, 0x10, 0, 0, 0x12, 0x34, 0x56, 0x3f]);
        assert_eq!(h.child(PROFILE_TYPE).unwrap().unwrap().value().unwrap(), b"easyims test SIM");
        let tags: Vec<_> = h.child(SERVICES).unwrap().unwrap().kids().unwrap().iter().map(|s| s.tag[0]).collect();
        assert_eq!(tags, [0x81, 0x82, 0x83, MILENAGE, 0x92]);

        assert_eq!(file_content(&mut pes[1], EF_ICCID), [0x98, 0, 0x01, 0x01, 0, 0, 0x21, 0x43, 0x65, 0xf3]);
        let usim = &mut pes[2];
        assert_eq!(file_content(usim, EF_IMSI), [8, 9, 0x10, 0x10, 0, 0, 0x10, 0x32, 0x54]);
        assert_eq!(file_content(usim, EF_ACC), [0, 0x20]);
        assert_eq!(file_content(usim, USIM_AD), [0, 0, 0, 2]);

        let isim = &mut pes[4];
        assert_eq!(file_content(isim, EF_IMPI), uri(&sum.impi));
        assert_eq!(file_content(isim, EF_DOMAIN), uri("ims.mnc001.mcc001.3gppnetwork.org"));
        // the other identities are gone, not just the first one replaced
        let impu = isim.child(EF_IMPU).unwrap().unwrap();
        assert_eq!(impu.kids().unwrap().len(), 2);
        assert_eq!(content(impu).unwrap(), uri(&sum.impu));
        // 32 bytes was too few: both grew
        for tag in [EF_IMPI, EF_DOMAIN] {
            let fcp = isim.child(tag).unwrap().unwrap().child(FCP).unwrap().unwrap();
            let size = fcp.child(EF_FILE_SIZE).unwrap().unwrap().value().unwrap().to_vec();
            assert!(size.len() == 1 && size[0] as usize >= 35, "{size:?}");
            // still before proprietaryEFInfo, as the SEQUENCE orders them
            let order: Vec<_> = fcp.kids().unwrap().iter().map(|k| k.tag[0]).collect();
            assert_eq!(order, [FILE_DESCRIPTOR, 0x83, 0x8b, EF_FILE_SIZE, 0xa5]);
        }
        assert_eq!(file_content(isim, ISIM_AD), [0, 0, 2]);

        for i in [3, 7] {
            let algo = pes[i].child(0xa1).unwrap().unwrap().child(0xa1).unwrap().unwrap();
            let mut v = |t| algo.kids().unwrap().iter().find(|k| k.tag == [t]).unwrap().value().unwrap().to_vec();
            assert_eq!((v(0x80), v(0x81)), (vec![1], vec![0]));
            assert_eq!(v(0x82), unhex(profile().ki).unwrap());
            assert_eq!(v(0x83), unhex(profile().opc).unwrap());
        }
        // and nothing left of the test identity
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("001010123456789") && !text.contains("test.3gpp.com"));
    }

    #[test]
    fn without_isim() {
        let mut p = profile();
        p.isim = false;
        let (out, sum) = personalize(&template(), &p).unwrap();
        assert!(!sum.isim && sum.keys == 1);
        let mut pes = parse(&out, 0).unwrap();
        let tags: Vec<u8> = pes.iter().map(|p| p.tag[0]).collect();
        // the ISIM, its optional files, PINs and keys, and its RFM are gone; the USIM's RFM stays
        assert_eq!(tags, [HEADER, MF, USIM, AKA, RFM, 0xaa]);
        let services: Vec<u8> = pes[0].child(SERVICES).unwrap().unwrap().kids().unwrap().iter().map(|s| s.tag[0]).collect();
        assert_eq!(services, [0x81, 0x83, MILENAGE, 0x92]);
        // EF-DIR: USIM, then CSIM moved up into the ISIM's record
        let dir = pes[1].child(EF_DIR).unwrap().unwrap();
        let data = written(dir).unwrap();
        let mut want = app(&USIM_AID, b"USIM");
        want.resize(0x21, 0xff);
        want.extend(app(&CSIM_AID, b"CSIM"));
        assert_eq!(data, want);
        assert!(!contains(&out, &ISIM_AID));
        // the USIM still gets the SIM
        assert_eq!(file_content(&mut pes[2], EF_IMSI), [8, 9, 0x10, 0x10, 0, 0, 0x10, 0x32, 0x54]);
        // with the ISIM kept, EF-DIR is as it was
        let (out, _) = personalize(&template(), &profile()).unwrap();
        let mut pes = parse(&out, 0).unwrap();
        assert!(contains(&written(pes[1].child(EF_DIR).unwrap().unwrap()).unwrap(), &ISIM_AID));
    }

    /// What sim esim writes, read back as a phone would.
    #[test]
    fn reads_back() {
        for isim in [true, false] {
            let mut p = profile();
            p.isim = isim;
            let (out, _) = personalize(&template(), &p).unwrap();
            assert_eq!(read(&out).unwrap(), Card {
                imsi: p.imsi.into(), iccid: p.iccid.into(), ki: p.ki.into(), opc: p.opc.into(), mnc_len: Some(2),
            });
        }
        // the template itself: the test algorithm isn't a SIM's
        assert!(read(&template()).unwrap_err().contains("test algorithm"));
        let t = template();
        for n in 0..t.len() {
            let _ = read(&t[..n]);
        }
    }

    #[test]
    fn round_trips() {
        let t = template();
        let mut out = Vec::new();
        parse(&t, 0).unwrap().iter().for_each(|p| encode(p, &mut out));
        assert_eq!(out, t);
    }

    #[test]
    fn refuses_what_it_cant_fill() {
        let mut no_keys = profile();
        (no_keys.ki, no_keys.opc) = ("", "");
        assert!(personalize(&template(), &no_keys).unwrap_err().contains("Open5GS"));
        let mut bad = profile();
        bad.imsi = "00101x";
        assert!(personalize(&template(), &bad).is_err());
        assert!(personalize(b"hello", &profile()).is_err());
        // cut anywhere, it fails rather than panics
        let t = template();
        for n in 0..t.len() {
            let _ = personalize(&t[..n], &profile());
        }
        let mut deep = cons(HEADER, vec![]);
        for _ in 0..40 {
            deep = cons(HEADER, vec![deep]);
        }
        let mut b = Vec::new();
        encode(&deep, &mut b);
        assert!(parse(&b, 0).unwrap_err().contains("deep"));
        // indefinite lengths aren't DER
        assert!(parse(&[0xa0, 0x80, 0, 0], 0).is_err());
    }
}
