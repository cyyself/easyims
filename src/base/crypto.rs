//! Ciphers, integrity, PRFs and Diffie-Hellman, named as IKEv2 and ESP name them.
//! The primitives come from RustCrypto; this file only combines them.

use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use hmac::Mac;
use num_bigint::BigUint;
use std::sync::OnceLock;
use subtle::ConstantTimeEq;

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("system random numbers");
    b
}

pub fn random_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    getrandom::fill(&mut b).expect("system random numbers");
    b
}

/// A random SPI that is never zero or in the reserved range (1-255).
pub fn random_spi() -> u32 {
    u32::from_be_bytes(random()) | 0x0001_0000
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

pub fn sha1(data: &[u8]) -> Vec<u8> {
    use sha1::Digest;
    sha1::Sha1::digest(data).to_vec()
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(data).to_vec()
}

pub fn md5(data: &[u8]) -> Vec<u8> {
    use md5::Digest;
    md5::Md5::digest(data).to_vec()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hash {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn len(self) -> usize {
        match self {
            Hash::Md5 => 16,
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }
    pub fn hmac(self, key: &[u8], data: &[&[u8]]) -> Vec<u8> {
        macro_rules! run {
            ($t:ty) => {{
                let mut m = <hmac::Hmac<$t> as hmac::KeyInit>::new_from_slice(key).unwrap();
                for d in data {
                    m.update(d);
                }
                m.finalize().into_bytes().to_vec()
            }};
        }
        match self {
            Hash::Md5 => run!(md5::Md5),
            Hash::Sha1 => run!(sha1::Sha1),
            Hash::Sha256 => run!(sha2::Sha256),
            Hash::Sha384 => run!(sha2::Sha384),
            Hash::Sha512 => run!(sha2::Sha512),
        }
    }
    /// prf+ of RFC 7296 section 2.13.
    pub fn prf_plus(self, key: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
        let (mut out, mut t) = (Vec::new(), Vec::new());
        let mut i = 1u8;
        while out.len() < n {
            t = self.hmac(key, &[&t, seed, &[i]]);
            out.extend_from_slice(&t);
            i = i.checked_add(1).expect("prf+ output too long");
        }
        out.truncate(n);
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cipher {
    Null,
    /// AES-CBC with this key length in bytes.
    AesCbc(usize),
    Des3,
    /// AES-GCM with a 16-byte tag; the key length excludes the 4-byte salt.
    AesGcm(usize),
}

impl Cipher {
    /// Bytes of key material, including the GCM salt.
    pub fn key_len(self) -> usize {
        match self {
            Cipher::Null => 0,
            Cipher::AesCbc(n) => n,
            Cipher::Des3 => 24,
            Cipher::AesGcm(n) => n + 4,
        }
    }
    pub fn is_aead(self) -> bool {
        matches!(self, Cipher::AesGcm(_))
    }
    /// Plaintext must be padded to a multiple of this.
    pub fn block(self) -> usize {
        match self {
            Cipher::Null | Cipher::AesGcm(_) => 4,
            Cipher::AesCbc(_) => 16,
            Cipher::Des3 => 8,
        }
    }
    pub fn iv_len(self) -> usize {
        match self {
            Cipher::Null => 0,
            Cipher::AesCbc(_) => 16,
            Cipher::Des3 | Cipher::AesGcm(_) => 8,
        }
    }
}

/// Integrity algorithm: a hash and how many bytes of its HMAC are sent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Integ {
    pub hash: Hash,
    pub icv: usize,
}

fn cbc<C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit>(key: &[u8], iv: &[u8], data: &mut [u8], enc: bool) {
    let c = C::new_from_slice(key).expect("cipher key length");
    let mut prev = iv.to_vec();
    let n = iv.len();
    for chunk in data.chunks_exact_mut(n) {
        let mut b = Block::<C>::default();
        if enc {
            for i in 0..n {
                b[i] = chunk[i] ^ prev[i];
            }
            c.encrypt_block(&mut b);
            chunk.copy_from_slice(&b);
            prev.copy_from_slice(&b);
        } else {
            b.copy_from_slice(chunk);
            c.decrypt_block(&mut b);
            for i in 0..n {
                let ct = chunk[i];
                chunk[i] = b[i] ^ prev[i];
                prev[i] = ct;
            }
        }
    }
}

pub fn aes128_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let c = aes::Aes128::new_from_slice(key).unwrap();
    let mut b = Block::<aes::Aes128>::default();
    b.copy_from_slice(block);
    c.encrypt_block(&mut b);
    let mut out = [0; 16];
    out.copy_from_slice(&b);
    out
}

/// Keys for one direction of an IKE SA or an ESP SA.
#[derive(Clone)]
pub struct Keys {
    pub cipher: Cipher,
    pub integ: Option<Integ>,
    pub ek: Vec<u8>,
    pub ak: Vec<u8>,
}

impl Keys {
    pub fn icv_len(&self) -> usize {
        if self.cipher.is_aead() {
            16
        } else {
            self.integ.map_or(0, |i| i.icv)
        }
    }
    fn crypt_cbc(&self, iv: &[u8], data: &mut [u8], enc: bool) {
        match self.cipher {
            Cipher::AesCbc(16) => cbc::<aes::Aes128>(&self.ek, iv, data, enc),
            Cipher::AesCbc(24) => cbc::<aes::Aes192>(&self.ek, iv, data, enc),
            Cipher::AesCbc(_) => cbc::<aes::Aes256>(&self.ek, iv, data, enc),
            Cipher::Des3 => cbc::<des::TdesEde3>(&self.ek, iv, data, enc),
            _ => {}
        }
    }
    fn gcm(&self, iv: &[u8], aad: &[u8], data: &[u8], enc: bool) -> Option<Vec<u8>> {
        use aes_gcm::aead::{Aead, Payload};
        let (key, salt) = self.ek.split_at(self.ek.len() - 4);
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(salt);
        nonce[4..].copy_from_slice(iv);
        macro_rules! run {
            ($t:ty) => {{
                let c = <$t>::new_from_slice(key).ok()?;
                let p = Payload { msg: data, aad };
                if enc { c.encrypt((&nonce).into(), p).ok() } else { c.decrypt((&nonce).into(), p).ok() }
            }};
        }
        match key.len() {
            16 => run!(aes_gcm::Aes128Gcm),
            24 => run!(aes_gcm::AesGcm<aes::Aes192, aes::cipher::consts::U12>),
            _ => run!(aes_gcm::Aes256Gcm),
        }
    }
    /// Encrypts and authenticates padded plaintext. Returns IV | ciphertext | ICV.
    /// `head` is everything before the IV. `counter` must never repeat for a GCM key.
    pub fn seal(&self, head: &[u8], mut plain: Vec<u8>, counter: u64) -> Vec<u8> {
        debug_assert_eq!(plain.len() % self.cipher.block(), 0);
        if self.cipher.is_aead() {
            let iv = counter.to_be_bytes();
            let mut out = iv.to_vec();
            out.extend(self.gcm(&iv, head, &plain, true).expect("GCM encryption"));
            return out;
        }
        let mut out = random_vec(self.cipher.iv_len());
        self.crypt_cbc(&out, &mut plain, true);
        out.extend_from_slice(&plain);
        if let Some(i) = self.integ {
            let mac = i.hash.hmac(&self.ak, &[head, &out]);
            out.extend_from_slice(&mac[..i.icv]);
        }
        out
    }
    /// Reverse of `seal`. None if it isn't authentic. The padding is still there.
    pub fn open(&self, head: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        let ivl = self.cipher.iv_len();
        if body.len() < ivl + self.icv_len() {
            return None;
        }
        if self.cipher.is_aead() {
            return self.gcm(&body[..ivl], head, &body[ivl..], false);
        }
        let (msg, icv) = body.split_at(body.len() - self.icv_len());
        let i = self.integ?;
        if !ct_eq(&i.hash.hmac(&self.ak, &[head, msg])[..i.icv], icv) {
            return None;
        }
        let mut plain = msg[ivl..].to_vec();
        if plain.len() % self.cipher.block() != 0 {
            return None;
        }
        self.crypt_cbc(&msg[..ivl], &mut plain, false);
        Some(plain)
    }
}

// ---- Diffie-Hellman ----

/// The MODP primes of RFC 2409 and RFC 3526, from their definition:
/// 2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) * pi) + c)
fn modp(group: u16) -> Option<&'static BigUint> {
    static P: [OnceLock<BigUint>; 5] = [const { OnceLock::new() }; 5];
    let (i, n, c) = match group {
        2 => (0, 1024u32, 129093u32),
        5 => (1, 1536, 741804),
        14 => (2, 2048, 124476),
        15 => (3, 3072, 1690314),
        16 => (4, 4096, 240904),
        _ => return None,
    };
    Some(P[i].get_or_init(|| {
        let one = BigUint::from(1u8);
        // Machin: pi = 16 atan(1/5) - 4 atan(1/239), with 64 guard bits
        let unit = &one << (n - 130 + 64);
        let atan = |x: u32| {
            let (mut term, mut pos, mut neg) = (&unit / x, BigUint::ZERO, BigUint::ZERO);
            let mut k = 1u32;
            while term != BigUint::ZERO {
                if k % 4 == 1 { pos += &term / k } else { neg += &term / k }
                term /= x * x;
                k += 2;
            }
            pos - neg
        };
        let pi: BigUint = (atan(5) * 16u32 - atan(239) * 4u32) >> 64u32;
        (&one << n) - (&one << (n - 64)) - &one + ((pi + c) << 64u32)
    }))
}

enum Secret {
    Modp(u16, BigUint),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    X25519(x25519_dalek::StaticSecret),
}

pub struct Dh {
    secret: Secret,
    pub public: Vec<u8>,
}

impl Dh {
    pub fn supported(group: u16) -> bool {
        matches!(group, 2 | 5 | 14 | 15 | 16 | 19 | 20 | 31)
    }
    pub fn new(group: u16) -> Option<Dh> {
        Some(match group {
            19 => {
                let s = loop {
                    if let Ok(s) = p256::SecretKey::from_slice(&random::<32>()) {
                        break s;
                    }
                };
                let public = s.public_key().to_sec1_bytes()[..].to_vec();
                Dh { public: uncompressed(public, |b| p256::PublicKey::from_sec1_bytes(b).ok().map(|k| {
                    use p256::elliptic_curve::sec1::ToSec1Point;
                    k.to_sec1_point(false).as_bytes()[1..].to_vec()
                })), secret: Secret::P256(s) }
            }
            20 => {
                let s = loop {
                    if let Ok(s) = p384::SecretKey::from_slice(&random::<48>()) {
                        break s;
                    }
                };
                let public = s.public_key().to_sec1_bytes()[..].to_vec();
                Dh { public: uncompressed(public, |b| p384::PublicKey::from_sec1_bytes(b).ok().map(|k| {
                    use p384::elliptic_curve::sec1::ToSec1Point;
                    k.to_sec1_point(false).as_bytes()[1..].to_vec()
                })), secret: Secret::P384(s) }
            }
            31 => {
                let s = x25519_dalek::StaticSecret::from(random::<32>());
                Dh { public: x25519_dalek::PublicKey::from(&s).as_bytes().to_vec(), secret: Secret::X25519(s) }
            }
            g => {
                let p = modp(g)?;
                let x = BigUint::from_bytes_be(&random::<48>());
                let public = fixed(&BigUint::from(2u8).modpow(&x, p), p);
                Dh { secret: Secret::Modp(g, x), public }
            }
        })
    }
    /// The shared secret, or None if the peer's value is invalid.
    pub fn shared(&self, peer: &[u8]) -> Option<Vec<u8>> {
        let point = || [&[4u8], peer].concat();
        match &self.secret {
            Secret::Modp(g, x) => {
                let p = modp(*g)?;
                let y = BigUint::from_bytes_be(peer);
                let one = BigUint::from(1u8);
                if peer.len() * 8 != p.bits() as usize || y <= one || y >= p - &one {
                    return None;
                }
                Some(fixed(&y.modpow(x, p), p))
            }
            Secret::P256(s) => {
                let k = p256::PublicKey::from_sec1_bytes(&point()).ok()?;
                Some(p256::ecdh::diffie_hellman(s.to_nonzero_scalar(), k.as_affine()).raw_secret_bytes().to_vec())
            }
            Secret::P384(s) => {
                let k = p384::PublicKey::from_sec1_bytes(&point()).ok()?;
                Some(p384::ecdh::diffie_hellman(s.to_nonzero_scalar(), k.as_affine()).raw_secret_bytes().to_vec())
            }
            Secret::X25519(s) => {
                let k: [u8; 32] = peer.try_into().ok()?;
                let r = s.diffie_hellman(&k.into());
                r.was_contributory().then(|| r.as_bytes().to_vec())
            }
        }
    }
}

fn uncompressed(b: Vec<u8>, f: impl Fn(&[u8]) -> Option<Vec<u8>>) -> Vec<u8> {
    f(&b).expect("own public key")
}

fn fixed(v: &BigUint, p: &BigUint) -> Vec<u8> {
    let (b, n) = (v.to_bytes_be(), (p.bits() as usize + 7) / 8);
    [vec![0; n - b.len()], b].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modp_primes_match_rfc3526() {
        // first and last 64-bit words are all ones, and the 2048-bit group's middle is as printed
        let h = modp(14).unwrap().to_str_radix(16);
        assert!(h.starts_with("ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"));
        assert!(h.ends_with("de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff"));
        assert!(modp(2).unwrap().to_str_radix(16).ends_with("49286651ece65381ffffffffffffffff"));
        for g in [2, 5, 14, 15, 16] {
            // safe primes: 2 is a quadratic residue, so 2^((p-1)/2) = 1
            let p = modp(g).unwrap();
            let one = BigUint::from(1u8);
            assert_eq!(BigUint::from(2u8).modpow(&((p - &one) >> 1u8), p), one, "group {g}");
        }
    }

    #[test]
    fn dh_agrees() {
        for g in [2, 5, 14, 15, 16, 19, 20, 31] {
            let (a, b) = (Dh::new(g).unwrap(), Dh::new(g).unwrap());
            assert_eq!(a.shared(&b.public).unwrap(), b.shared(&a.public).unwrap(), "group {g}");
            assert!(a.shared(&vec![0; b.public.len()]).is_none(), "group {g} accepts zero");
            assert!(a.shared(&[1, 2, 3]).is_none());
        }
    }

    #[test]
    fn seal_open() {
        let sha1 = Some(Integ { hash: Hash::Sha1, icv: 12 });
        for (cipher, integ) in [
            (Cipher::Null, sha1), (Cipher::AesCbc(16), sha1), (Cipher::AesCbc(24), sha1),
            (Cipher::AesCbc(32), sha1), (Cipher::Des3, sha1), (Cipher::AesGcm(16), None),
            (Cipher::AesGcm(24), None), (Cipher::AesGcm(32), None),
        ] {
            let k = Keys { cipher, integ, ek: random_vec(cipher.key_len()), ak: random_vec(20) };
            let sealed = k.seal(b"head", vec![7; 48], 1);
            assert_eq!(k.open(b"head", &sealed).unwrap(), vec![7; 48]);
            assert!(k.open(b"tail", &sealed).is_none());
            for i in 0..sealed.len() {
                let mut bad = sealed.clone();
                bad[i] ^= 1;
                assert!(k.open(b"head", &bad).is_none(), "{cipher:?} byte {i}");
                assert!(k.open(b"head", &sealed[..i]).is_none());
            }
        }
    }
}
