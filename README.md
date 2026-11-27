# eme2

[![Docs][docs-image]][docs-link]
![Apache2/MIT licensed][license-image]
![Rust Version][rustc-image]

Generic implementation of the [EME2][EME2-IEEE] (ECB-Mask-ECB) wide-block cipher mode of operation.

Mode functionality is accessed using traits from the re-exported [`cipher`][cipher-doc] crate.

## ⚠️ Security Warning: Hazmat!

EME2 does not authenticate: a modified ciphertext decrypts to random-looking plaintext
instead of an error. Combine it with a MAC when integrity matters.

EME2 is deterministic: equal plaintexts under equal key and associated data give equal
ciphertexts. IEEE Std 1619.2 therefore requires distinct associated data (e.g. the sector
number) for distinct data units.

## Standards and Specifications

This crate implements **IEEE Std 1619.2 EME2-AES**, which is the **EME\*** mode of Halevi
instantiated with a 128-bit block cipher. It is generic over any block cipher from the
`cipher` crate.

The two documents describe the same algorithm but differ in encoding. IEEE's `mult-by-alpha`
is little-endian, while EME*'s `2L` is msb-first. The key schedule differs too. This crate
follows IEEE Std 1619.2 throughout.

### Key layout

The key is `K_AD | K_ECB | K_cipher`, as in the published standard:

* `K_AD` and `K_ECB` are two block-sized mask keys.
* `K_cipher` is the key of the inner block cipher, placed last.

EME2-AES-128 therefore takes a 48-byte key and EME2-AES-256 a 64-byte key.

### Reference documents

* **EME2 (standard):** [IEEE Std 1619.2-2025: IEEE Standard for Wide-Block Encryption for Shared Storage Media][EME2-IEEE].
  The repository copy at `docs/eme2-ieee.pdf` is an **older pre-publication draft**. It
  places the AES key *first* in the key, so do not use it as an interop reference. It is
  not included in the published crate.
* **EME\* (paper):** ["EME*: extending EME to handle arbitrary-length messages with associated data" (Shai Halevi, 2004)][EME-Paper],
  with a copy at `docs/2004-125.pdf`.

### Verification

The official test vectors (Annex C of the standard) are not freely available. Instead:

* `tests/kat/vectors.txt` holds known answers for EME2-AES-128 and EME2-AES-256. They come
  from `tools/eme2_oracle.py`, an independent line-by-line transcription of the
  [reference C code by Halevi and Finney][eme2-ref].
* `tools/eme2_ref_check.c` checks every vector against that unmodified C code, in both
  directions.
* The vectors cover:
  * one block and partial last blocks;
  * 0 to 64 bytes of associated data;
  * both sides of the mask restarts at blocks 129 and 257.

## Cipher Compatibility

By default, only block ciphers with a **16-byte (128-bit) block size** are accepted. The
`EmePoly` bound rejects any other block size at compile time.

The implementation is tested with:
* `aes` (AES-128, AES-256)
* `serpent`

### `extended` feature: 256/512/1024-bit blocks

The `extended` feature lets the same `Eme2<C>` accept 256-, 512- and 1024-bit block ciphers,
such as `Threefish256`, `Threefish512` and `Threefish1024`. It follows EME* for a general
block size `n`:

* arithmetic in GF(2^n);
* a fresh mask every `n` blocks.

| n    | Reduction polynomial               |
|------|------------------------------------|
| 128  | x^128 + x^7 + x^2 + x + 1 (IEEE)   |
| 256  | x^256 + x^10 + x^5 + x^2 + 1       |
| 512  | x^512 + x^8 + x^5 + x^2 + 1        |
| 1024 | x^1024 + x^23 + x^22 + x^9 + 1     |

Each polynomial is the lexicographically first primitive pentanomial, which is the rule EME*
prescribes. `tools/check_poly.py` verifies that each one is irreducible and primitive. It
uses the complete factorizations of `2^n − 1`, which are known for these `n` because the
Fermat numbers F0–F9 are fully factored.

> [!WARNING]
> **This goes beyond IEEE Std 1619.2, which only defines 128-bit blocks.** EME*'s proof is
> stated for any `n`, but it has not been reviewed for these instantiations, and no
> third-party test vectors exist for them. Treat these block sizes as experimental.

## Migrating from Stream Ciphers (e.g., CTR Mode)

Because `eme2` implements RustCrypto's `KeyIvInit` trait, you create the cipher the same way
as a stream cipher like `ctr`. The IV is treated as associated data:

```rust,ignore
// CTR Mode Initialization
let cipher = Ctr128BE::<Aes128>::new(&key.into(), &nonce.into());

// EME2 Mode Initialization
let cipher = Eme2::<Aes128>::new(&key.into(), &tweak.into());
```

However, **execution differs**. A stream cipher encrypts and decrypts with the same
operation, so it uses the `StreamCipher` trait. EME2 is a wide-block cipher whose two
directions are different operations. It therefore exposes explicit `.encrypt()` and
`.decrypt()` methods instead:

```rust,ignore
// Stream Ciphers (CTR)
cipher.apply_keystream(&mut data); // Handles both encryption and decryption

// Wide-Block Ciphers (EME2)
cipher.encrypt(&mut data).expect("encryption succeeded");
cipher.decrypt(&mut data).expect("decryption succeeded");
```

## Usage Examples

### 1. Encryption with a tweak

```rust
use aes::Aes256;
use cipher::KeyIvInit;
use eme2::Eme2;

type Aes256Eme2 = Eme2<Aes256>;

let key = [0x42; 64]; // K_AD | K_ECB | AES-256 key
let tweak = [0x11; 16];
let mut data = vec![0u8; 64];

// The tweak is hashed as associated data, see `Eme2::hash_ad`.
let cipher = Aes256Eme2::new(&key.into(), &tweak.into());

cipher.encrypt(&mut data).expect("encryption succeeded");
cipher.decrypt(&mut data).expect("decryption succeeded");
```

### 2. Encryption with associated data

```rust
use aes::Aes256;
use cipher::KeyInit;
use eme2::Eme2;

type Aes256Eme2 = Eme2<Aes256>;

let key = [0x42; 64];
let mut data = vec![0u8; 64];

let cipher = <Aes256Eme2 as KeyInit>::new(&key.into());

let associated_data = b"associated data";
cipher.encrypt_with_ad(associated_data, &mut data).expect("encryption succeeded");
cipher.decrypt_with_ad(associated_data, &mut data).expect("decryption succeeded");
```

## License

Licensed under either of:

 * [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
 * [MIT license](http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[docs-image]: https://docs.rs/eme2/badge.svg
[docs-link]: https://docs.rs/eme2/
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.89+-blue.svg

[//]: # (general links)

[EME2-IEEE]: https://standards.ieee.org/ieee/1619.2/11949/
[EME-Paper]: https://eprint.iacr.org/2004/125.pdf
[eme2-ref]: https://github.com/rfjakob/crypto1619
[cipher-doc]: https://docs.rs/cipher/
