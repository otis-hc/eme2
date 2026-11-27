//! Randomized properties of EME2 for every supported block cipher.

use cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, Iv, Key, KeyInit, KeyIvInit,
    KeySizeUser, typenum::Unsigned,
};
use eme2::{Eme2, EmePoly, Error};

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::fill(&mut buf[..]);
    buf
}

fn flip_random_bit(buf: &mut [u8]) {
    let bit = rand::random_range(0..buf.len() * 8);
    buf[bit / 8] ^= 1 << (bit % 8);
}

/// A strong PRP changes every output block when any input bit changes;
/// partial last blocks are skipped as they may collide by chance.
fn assert_full_blocks_differ(a: &[u8], b: &[u8], bs: usize, what: &str) {
    for (i, (x, y)) in a.chunks_exact(bs).zip(b.chunks_exact(bs)).enumerate() {
        assert_ne!(x, y, "{what}: block {i} unchanged (len={})", a.len());
    }
}

fn check_properties<C>()
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit,
    C::BlockSize: EmePoly,
    Eme2<C>: KeyInit + KeyIvInit,
{
    let bs = C::BlockSize::USIZE;
    let key = Key::<Eme2<C>>::try_from(&random_bytes(<Eme2<C>>::key_size())[..]).unwrap();
    let cipher = <Eme2<C> as KeyInit>::new(&key);

    let mut short = random_bytes(rand::random_range(0..bs));
    assert_eq!(cipher.encrypt(&mut short), Err(Error::DataTooShort));
    assert_eq!(
        cipher.decrypt_with_ad(b"ad", &mut short),
        Err(Error::DataTooShort)
    );

    // A new mask starts every 8·bs blocks: probe both sides of the first two restarts.
    let restart = 8 * bs * bs;
    let lens = [
        bs,
        bs + 1,
        restart,
        restart + bs,
        restart + bs + 1,
        2 * restart + bs,
        rand::random_range(bs..2 * restart + 2 * bs),
    ];
    for len in lens {
        let pt = random_bytes(len);
        let ad = random_bytes(rand::random_range(0..3 * bs));

        let mut ct = pt.clone();
        cipher.encrypt_with_ad(&ad, &mut ct).unwrap();
        let mut back = ct.clone();
        cipher.decrypt_with_ad(&ad, &mut back).unwrap();
        assert_eq!(back, pt, "roundtrip (len={len})");

        let mut other = pt.clone();
        flip_random_bit(&mut other);
        cipher.encrypt_with_ad(&ad, &mut other).unwrap();
        assert_full_blocks_differ(&ct, &other, bs, "plaintext bit flip");

        let mut other = ct.clone();
        flip_random_bit(&mut other);
        cipher.decrypt_with_ad(&ad, &mut other).unwrap();
        assert_full_blocks_differ(&pt, &other, bs, "ciphertext bit flip");

        let mut other_ad = ad;
        other_ad.push(rand::random());
        let mut other = pt;
        cipher.encrypt_with_ad(&other_ad, &mut other).unwrap();
        assert_full_blocks_differ(&ct, &other, bs, "associated data change");
    }

    // The tweak-based entry points all agree with `encrypt_with_ad`.
    let pt = random_bytes(rand::random_range(bs..4 * bs));
    let iv = Iv::<Eme2<C>>::try_from(&random_bytes(bs)[..]).unwrap();
    let encrypt_with_ad = |ad: &[u8]| {
        let mut buf = pt.clone();
        cipher.encrypt_with_ad(ad, &mut buf).unwrap();
        buf
    };
    let encrypt_with = |mode: &Eme2<C>| {
        let mut buf = pt.clone();
        mode.encrypt(&mut buf).unwrap();
        buf
    };
    let mut with_t_star = <Eme2<C> as KeyInit>::new(&key);
    with_t_star.set_t_star(cipher.hash_ad(&iv));

    assert_eq!(encrypt_with(&cipher), encrypt_with_ad(&[]));
    assert_eq!(
        encrypt_with(&<Eme2<C> as KeyIvInit>::new(&key, &iv)),
        encrypt_with_ad(&iv)
    );
    assert_eq!(encrypt_with(&with_t_star), encrypt_with_ad(&iv));
}

#[test]
fn aes128() {
    check_properties::<aes::Aes128>();
}

#[test]
fn aes256() {
    check_properties::<aes::Aes256>();
}

#[test]
fn serpent() {
    check_properties::<serpent::Serpent>();
}

#[cfg(feature = "extended")]
#[test]
fn threefish256() {
    check_properties::<threefish::Threefish256>();
}

#[cfg(feature = "extended")]
#[test]
fn threefish512() {
    check_properties::<threefish::Threefish512>();
}

#[cfg(feature = "extended")]
#[test]
fn threefish1024() {
    check_properties::<threefish::Threefish1024>();
}

#[test]
fn key_layout_and_names() {
    assert_eq!(<Eme2<aes::Aes128>>::key_size(), 48);
    assert_eq!(<Eme2<aes::Aes256>>::key_size(), 64);
    assert_eq!(<Eme2<aes::Aes256> as BlockSizeUser>::block_size(), 16);
    let cipher = <Eme2<aes::Aes128> as KeyInit>::new(&[0; 48].into());
    assert_eq!(format!("{cipher:?}"), "Eme2<Aes128> { ... }");
}
