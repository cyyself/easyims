//! The ePDG's RSA key and certificate. Phones don't check who signed it, but they want one,
//! so it's made once, signed by a CA whose key is thrown away.

use crate::base::crypto::{random, sha1};
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::PrivateKey;
use std::path::Path;

pub struct Identity {
    key: PrivateKey,
    /// The certificate, DER.
    pub cert: Vec<u8>,
}

const SHA256_RSA: &[u8] = &[0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0b, 5, 0];

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match body.len() {
        n @ 0..=127 => out.push(n as u8),
        n @ 128..=255 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

fn new_key() -> PrivateKey {
    let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
    PrivateKey::new(&mut rng, 2048).expect("RSA key generation")
}

fn certificate(subject: &str, key: &PrivateKey, issuer: &str, issuer_key: &PrivateKey, sans: &[&str]) -> Vec<u8> {
    let name = |s: &str| der(0x30, &[&der(0x31, &[&der(0x30, &[&[6, 3, 0x55, 4, 3], &der(0x0c, &[s.as_bytes()])])])]);
    let ext = |id: u8, critical: bool, v: &[u8]| {
        let c: &[u8] = if critical { &[1, 1, 0xff] } else { &[] };
        der(0x30, &[&[6, 3, 0x55, 0x1d, id], c, &der(4, &[v])])
    };
    let exts = if sans.is_empty() {
        // basicConstraints CA, keyUsage keyCertSign
        [ext(19, true, &[0x30, 3, 1, 1, 0xff]), ext(15, true, &[3, 2, 2, 4])].concat()
    } else {
        let names: Vec<u8> = sans.iter().flat_map(|n| der(0x82, &[n.as_bytes()])).collect();
        // subjectAltName, extendedKeyUsage serverAuth
        [ext(17, false, &der(0x30, &[&names])),
         ext(37, false, &[0x30, 0x0a, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1])].concat()
    };
    let mut serial = random::<16>();
    serial[0] = serial[0] & 0x7f | 0x40;
    let spki = key.to_public_key().to_public_key_der().unwrap();
    let tbs = der(0x30, &[
        &der(0xa0, &[&[2, 1, 2]]),
        &der(2, &[&serial]),
        SHA256_RSA,
        &name(issuer),
        &der(0x30, &[&der(0x17, &[b"250101000000Z"]), &der(0x17, &[b"491231235959Z"])]),
        &name(subject),
        spki.as_bytes(),
        &der(0xa3, &[&der(0x30, &[&exts])]),
    ]);
    let sig = sign_sha256(issuer_key, &tbs);
    der(0x30, &[&tbs, SHA256_RSA, &der(3, &[&[0], &sig])])
}

fn sign_sha256(key: &PrivateKey, data: &[u8]) -> Vec<u8> {
    key.sign(Pkcs1v15Sign::new::<sha2::Sha256>(), &crate::base::crypto::sha256(data)).expect("RSA signature")
}

impl Identity {
    pub fn generate(epdg: &str) -> Identity {
        let (ca, key) = (new_key(), new_key());
        let cert = certificate(epdg, &key, "easyims CA", &ca, &[epdg, "ims"]);
        Identity { key, cert }
    }

    /// Loads epdg.key and epdg.crt (DER), creating them the first time.
    pub fn load(dir: &Path, epdg: &str) -> Result<Identity, String> {
        let (kp, cp) = (dir.join("epdg.key"), dir.join("epdg.crt"));
        if !kp.exists() {
            let id = Identity::generate(epdg);
            let der = id.key.to_pkcs8_der().map_err(|e| e.to_string())?;
            for (p, d) in [(&cp, &id.cert[..]), (&kp, der.as_bytes())] {
                crate::sim::store::write_private(p, d).map_err(|e| format!("{}: {e}", p.display()))?;
            }
            return Ok(id);
        }
        let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
        let key = PrivateKey::from_pkcs8_der(&read(&kp)?).map_err(|e| format!("{}: {e}", kp.display()))?;
        Ok(Identity { key, cert: read(&cp)? })
    }

    /// IKEv2 authentication method and data. Method 14 (RFC 7427) if the phone knows it,
    /// otherwise method 1, which is fixed to SHA-1.
    pub fn ike_auth(&self, octets: &[u8], rfc7427: bool) -> (u8, Vec<u8>) {
        if rfc7427 {
            let mut v = vec![SHA256_RSA.len() as u8];
            v.extend(SHA256_RSA);
            v.extend(sign_sha256(&self.key, octets));
            (14, v)
        } else {
            (1, self.key.sign(Pkcs1v15Sign::new::<sha1::Sha1>(), &sha1(octets)).expect("RSA signature"))
        }
    }
}
