use cipher::{Array, typenum::U16};
use hybrid_array::ArraySize;

#[cfg(feature = "extended")]
use cipher::typenum::{U32, U64, U128};

/// Block sizes EME2 is defined for, each with its GF(2^n) reduction polynomial.
///
/// The field is `GF(2)[x] / (x^n + POLY(x))`, `n` being the block size in bits,
/// with blocks read little-endian exactly as IEEE Std 1619.2's `mult-by-alpha`.
/// Each polynomial is the lexicographically first primitive polynomial of minimum
/// weight, the rule the EME* paper prescribes. 128 bits is the IEEE polynomial;
/// the wider ones are only implemented with the `extended` feature.
pub trait EmePoly: ArraySize {
    /// Low-order terms of the reduction polynomial.
    const POLY: u64;
}

impl EmePoly for U16 {
    /// x^128 + x^7 + x^2 + x + 1
    const POLY: u64 = 0x87;
}

#[cfg(feature = "extended")]
impl EmePoly for U32 {
    /// x^256 + x^10 + x^5 + x^2 + 1
    const POLY: u64 = 0x425;
}

#[cfg(feature = "extended")]
impl EmePoly for U64 {
    /// x^512 + x^8 + x^5 + x^2 + 1
    const POLY: u64 = 0x125;
}

#[cfg(feature = "extended")]
impl EmePoly for U128 {
    /// x^1024 + x^23 + x^22 + x^9 + 1
    const POLY: u64 = 0xc0_0201;
}

/// Multiplies `x` by the primitive element α (doubling), in constant time.
pub fn mult_by_alpha<N: EmePoly>(x: &Array<u8, N>) -> Array<u8, N> {
    let mut y = Array::<u8, N>::default();
    let mut carry = 0u64;
    for (out, limb) in y
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(x.as_chunks::<8>().0)
    {
        let v = u64::from_le_bytes(*limb);
        *out = ((v << 1) | carry).to_le_bytes();
        carry = v >> 63;
    }
    let reduce = N::POLY & 0u64.wrapping_sub(carry);
    for (out, r) in y.iter_mut().zip(reduce.to_le_bytes()) {
        *out ^= r;
    }
    y
}
