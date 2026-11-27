//! EME2-AES known answers from `tools/eme2_oracle.py`, a transcription of the
//! IEEE 1619.2 reference code by Halevi and Finney, and checked against the
//! original C code with `tools/eme2_ref_check.c`. The official vectors in
//! Annex C of the standard are not freely available.
//!
//! The vectors cover AES-128 and AES-256, one block, partial last blocks,
//! associated data of 0 to 64 bytes, and both mask restarts (blocks 129 and
//! 257), with full and partial last blocks around them.

use aes::{Aes128, Aes256};
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use eme2::{Eme2, EmePoly};

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn check<C>(cipher: &Eme2<C>, ad: &[u8], pt: &[u8], ct: &[u8])
where
    C: BlockCipherEncrypt + BlockCipherDecrypt,
    C::BlockSize: EmePoly,
{
    let mut buf = pt.to_vec();
    cipher.encrypt_with_ad(ad, &mut buf).unwrap();
    assert_eq!(buf, ct, "encrypt: len={} ad_len={}", pt.len(), ad.len());
    cipher.decrypt_with_ad(ad, &mut buf).unwrap();
    assert_eq!(buf, pt, "decrypt: len={} ad_len={}", pt.len(), ad.len());
}

#[test]
fn reference_vectors() {
    let vectors = include_str!("vectors.txt");
    for line in vectors.lines() {
        let [key, ad, pt, ct] = line
            .split(' ')
            .map(hex)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        match key.len() {
            48 => check(
                &Eme2::<Aes128>::new_from_slice(&key).unwrap(),
                &ad,
                &pt,
                &ct,
            ),
            64 => check(
                &Eme2::<Aes256>::new_from_slice(&key).unwrap(),
                &ad,
                &pt,
                &ct,
            ),
            n => panic!("unexpected key length {n}"),
        }
    }
    assert_eq!(vectors.lines().count(), 16);
}
