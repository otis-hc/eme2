//! Generic implementation of the [EME2][1] (ECB-Mask-ECB) wide-block cipher mode.
//!
//! [![Docs](https://docs.rs/eme2/badge.svg)](https://docs.rs/eme2/)
//!
//! EME2 is a tweakable strong pseudorandom permutation over messages of one
//! block or longer: every ciphertext bit depends on every plaintext bit and on
//! the associated data. This crate implements IEEE Std 1619.2 EME2-AES, which
//! is the EME* mode of [Halevi][2] instantiated with AES, generically over any
//! block cipher from the [`cipher`] crate.
//!
//! ## ⚠️ Security Warning: Hazmat!
//!
//! EME2 does not authenticate: a modified ciphertext decrypts to random-looking
//! plaintext instead of an error. Combine it with a MAC when integrity matters.
//! It is deterministic: equal plaintexts under equal key and associated data
//! give equal ciphertexts, so IEEE Std 1619.2 requires distinct associated data
//! (e.g. the sector number) for distinct data units.
//!
//! ## Key layout
//!
//! The key is `K_AD | K_ECB | K_cipher` as in IEEE Std 1619.2: two block-sized
//! mask keys followed by the key of the inner cipher. EME2-AES-128 takes a
//! 48-byte key, EME2-AES-256 a 64-byte key.
//!
//! ## Examples
//!
//! ### Encryption with associated data
//!
//! ```
//! use eme2::{Eme2, cipher::KeyInit};
//!
//! let key = [0x42; 64];
//! let plaintext = b"hello world! this is my plaintext! it needs to be longer.";
//! let mut buf = plaintext.to_vec();
//!
//! let cipher = Eme2::<aes::Aes256>::new(&key.into());
//!
//! cipher.encrypt_with_ad(b"sector 7", &mut buf).unwrap();
//! assert_ne!(buf[..], plaintext[..]);
//!
//! cipher.decrypt_with_ad(b"sector 7", &mut buf).unwrap();
//! assert_eq!(buf[..], plaintext[..]);
//! ```
//!
//! ### Encryption with a block-sized tweak
//!
//! [`KeyIvInit`](cipher::KeyIvInit) treats the IV as associated data, so it
//! is a drop-in for code written against stream ciphers such as `ctr`. Unlike
//! a stream cipher, EME2 encryption and decryption differ, hence the explicit
//! [`Eme2::encrypt`] and [`Eme2::decrypt`] instead of `apply_keystream`.
//!
//! ```
//! use eme2::{Eme2, cipher::KeyIvInit};
//!
//! let key = [0x42; 48];
//! let tweak = [0x24; 16];
//! let mut buf = [0u8; 64];
//!
//! let cipher = Eme2::<aes::Aes128>::new(&key.into(), &tweak.into());
//! cipher.encrypt(&mut buf).unwrap();
//! cipher.decrypt(&mut buf).unwrap();
//! assert_eq!(buf, [0u8; 64]);
//! ```
//!
//! ## Extended feature
//!
//! By default only 128-bit block ciphers are accepted. The `extended` feature
//! adds 256-, 512- and 1024-bit blocks (e.g. `Threefish`), following EME*
//! for a general block size `n`: arithmetic in GF(2^n), and a fresh mask every
//! `n` blocks. See [`EmePoly`] for the polynomials, each verified primitive.
//!
//! This is **not standardized**: IEEE Std 1619.2 only defines 128-bit blocks,
//! and EME*'s proof is stated for any `n` but has not been reviewed for these
//! instantiations. No third-party test vectors exist for them.
//!
//! [1]: https://standards.ieee.org/ieee/1619.2/11949/
//! [2]: https://eprint.iacr.org/2004/125

#![no_std]
#![forbid(unsafe_code, elided_lifetimes_in_paths)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

mod eme2;
mod gf;

pub use crate::eme2::{Eme2, Error};
pub use crate::gf::EmePoly;
pub use cipher;
