use crate::gf::{EmePoly, mult_by_alpha};
use cipher::{
    AlgorithmName, Block, BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, Iv, IvSizeUser,
    Key, KeyInit, KeyIvInit, KeySizeUser, typenum::Sum, typenum::Unsigned,
};
use core::{fmt, ops::Add};
use hybrid_array::ArraySize;

#[cfg(feature = "zeroize")]
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Wipes per-call secrets when the `zeroize` feature is enabled.
macro_rules! wipe {
    ($($secret:expr),+ $(,)?) => {
        #[cfg(feature = "zeroize")]
        {
            $($secret.zeroize();)+
        }
    };
}

/// Error type for EME2 operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The data is shorter than one cipher block.
    DataTooShort,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DataTooShort => f.write_str("EME2 data must be at least one block long"),
        }
    }
}

impl core::error::Error for Error {}

/// Two block lengths followed by the inner cipher's key: `K_AD | K_ECB | K_cipher`.
type Eme2KeySize<C> = Sum<
    Sum<<C as BlockSizeUser>::BlockSize, <C as BlockSizeUser>::BlockSize>,
    <C as KeySizeUser>::KeySize,
>;

/// EME2 wide-block cipher mode (IEEE Std 1619.2), generic over the block cipher `C`.
///
/// The key is `K_AD | K_ECB | K_cipher` as in IEEE Std 1619.2: two block-sized
/// mask keys followed by the key of `C`, so EME2-AES-128 takes 48 bytes and
/// EME2-AES-256 takes 64 bytes.
///
/// `C` must have a 128-bit block, unless the `extended` feature is enabled
/// (see the [crate docs](crate#extended-feature)).
///
/// The `zeroize` feature wipes `K_AD`, `K_ECB` and the current `T_star` on drop.
/// It also wipes selected temporary buffers before returning. Compiler-generated
/// copies may remain. The key schedule of `C` is wiped only if
/// `C` itself zeroizes on drop (e.g. `aes` with its own `zeroize` feature).
#[derive(Clone)]
#[cfg_attr(feature = "zeroize", derive(ZeroizeOnDrop))]
pub struct Eme2<C: BlockSizeUser> {
    #[cfg_attr(feature = "zeroize", zeroize(skip))]
    cipher: C,
    k_ad: Block<C>,
    k_ecb: Block<C>,
    t_star: Block<C>,
}

impl<C: BlockSizeUser> BlockSizeUser for Eme2<C> {
    type BlockSize = C::BlockSize;
}

impl<C: BlockSizeUser> IvSizeUser for Eme2<C> {
    type IvSize = C::BlockSize;
}

impl<C> KeySizeUser for Eme2<C>
where
    C: BlockSizeUser + KeySizeUser,
    C::BlockSize: Add<C::BlockSize>,
    Sum<C::BlockSize, C::BlockSize>: Add<C::KeySize>,
    Eme2KeySize<C>: ArraySize,
{
    type KeySize = Eme2KeySize<C>;
}

impl<C> KeyInit for Eme2<C>
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit,
    C::BlockSize: EmePoly + Add<C::BlockSize>,
    Sum<C::BlockSize, C::BlockSize>: Add<C::KeySize>,
    Eme2KeySize<C>: ArraySize,
{
    fn new(key: &Key<Self>) -> Self {
        let (k_ad, rest) = key.split_at(C::BlockSize::USIZE);
        let (k_ecb, k_cipher) = rest.split_at(C::BlockSize::USIZE);
        // Lengths are fixed by `Eme2KeySize`, so none of these conversions can fail.
        let mut mode = Self {
            cipher: C::new_from_slice(k_cipher).unwrap_or_else(|_| unreachable!()),
            k_ad: Block::<C>::try_from(k_ad).unwrap_or_else(|_| unreachable!()),
            k_ecb: Block::<C>::try_from(k_ecb).unwrap_or_else(|_| unreachable!()),
            t_star: Block::<C>::default(),
        };
        mode.t_star = mode.hash_ad(&[]);
        mode
    }
}

impl<C> KeyIvInit for Eme2<C>
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit,
    C::BlockSize: EmePoly + Add<C::BlockSize>,
    Sum<C::BlockSize, C::BlockSize>: Add<C::KeySize>,
    Eme2KeySize<C>: ArraySize,
{
    /// Creates the mode with `T_star = hash_ad(iv)`, i.e. `iv` is used as the
    /// associated data.
    fn new(key: &Key<Self>, iv: &Iv<Self>) -> Self {
        let mut mode = <Self as KeyInit>::new(key);
        mode.t_star = mode.hash_ad(iv);
        mode
    }
}

impl<C: BlockSizeUser + AlgorithmName> AlgorithmName for Eme2<C> {
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Eme2<")?;
        C::write_alg_name(f)?;
        f.write_str(">")
    }
}

impl<C: BlockSizeUser + AlgorithmName> fmt::Debug for Eme2<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        <Self as AlgorithmName>::write_alg_name(f)?;
        f.write_str(" { ... }")
    }
}

impl<C> Eme2<C>
where
    C: BlockCipherEncrypt + BlockCipherDecrypt,
    C::BlockSize: EmePoly,
{
    /// Hashes associated data `T` into the tweak `T_star` (IEEE Std 1619.2, function `H`).
    ///
    /// # Example
    ///
    /// ```
    /// use eme2::{Eme2, cipher::KeyInit};
    ///
    /// let mut cipher = Eme2::<aes::Aes128>::new(&[0x42; 48].into());
    /// cipher.set_t_star(cipher.hash_ad(b"sector 7"));
    ///
    /// let mut a = [0u8; 32];
    /// let mut b = [0u8; 32];
    /// cipher.encrypt(&mut a).unwrap();
    /// cipher.encrypt_with_ad(b"sector 7", &mut b).unwrap();
    /// assert_eq!(a, b);
    /// ```
    pub fn hash_ad(&self, ad: &[u8]) -> Block<C> {
        let mut k = self.k_ad.clone();
        if ad.is_empty() {
            self.cipher.encrypt_block(&mut k);
            return k;
        }

        let mut t_star = Block::<C>::default();
        let mut absorb = |block: &mut Block<C>, k: &Block<C>| {
            xor_in::<C>(block, k);
            self.cipher.encrypt_block(block);
            xor_in::<C>(block, k);
            xor_in::<C>(&mut t_star, block);
        };

        let (blocks, tail) = Block::<C>::slice_as_chunks(ad);
        let mut tt = Block::<C>::default();
        for t in blocks {
            k = mult_by_alpha(&k);
            tt.copy_from_slice(t);
            absorb(&mut tt, &k);
        }
        if !tail.is_empty() {
            // A padded last block takes one extra doubling.
            k = mult_by_alpha(&mult_by_alpha(&k));
            tt = pad::<C>(tail);
            absorb(&mut tt, &k);
        }
        wipe!(k, tt);
        t_star
    }

    /// Returns the tweak `T_star` used by [`Eme2::encrypt`] and [`Eme2::decrypt`].
    pub const fn t_star(&self) -> &Block<C> {
        &self.t_star
    }

    /// Sets the tweak `T_star` used by [`Eme2::encrypt`] and [`Eme2::decrypt`].
    ///
    /// The value is used as-is; derive it from associated data with [`Eme2::hash_ad`].
    pub fn set_t_star(&mut self, t_star: Block<C>) {
        self.t_star = t_star;
    }

    /// Encrypts `data` in place under the current `T_star`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DataTooShort`] if `data` is shorter than one block.
    pub fn encrypt(&self, data: &mut [u8]) -> Result<(), Error> {
        self.transform(&self.t_star, data, true)
    }

    /// Decrypts `data` in place under the current `T_star`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DataTooShort`] if `data` is shorter than one block.
    pub fn decrypt(&self, data: &mut [u8]) -> Result<(), Error> {
        self.transform(&self.t_star, data, false)
    }

    /// Encrypts `data` in place with associated data `ad`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DataTooShort`] if `data` is shorter than one block.
    pub fn encrypt_with_ad(&self, ad: &[u8], data: &mut [u8]) -> Result<(), Error> {
        self.transform_with_ad(ad, data, true)
    }

    /// Decrypts `data` in place with associated data `ad`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DataTooShort`] if `data` is shorter than one block.
    pub fn decrypt_with_ad(&self, ad: &[u8], data: &mut [u8]) -> Result<(), Error> {
        self.transform_with_ad(ad, data, false)
    }

    fn transform_with_ad(&self, ad: &[u8], data: &mut [u8], encrypt: bool) -> Result<(), Error> {
        #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
        let mut t_star = self.hash_ad(ad);
        let res = self.transform(&t_star, data, encrypt);
        wipe!(t_star);
        res
    }

    /// IEEE Std 1619.2 Table 3 (encryption); with `encrypt == false` every
    /// cipher call becomes a decryption, which is exactly Table 4. Names follow
    /// the encryption direction.
    fn transform(&self, t_star: &Block<C>, data: &mut [u8], encrypt: bool) -> Result<(), Error> {
        if data.len() < C::BlockSize::USIZE {
            return Err(Error::DataTooShort);
        }
        let ecb = |blocks: &mut [Block<C>]| {
            if encrypt {
                self.cipher.encrypt_blocks(blocks);
            } else {
                self.cipher.decrypt_blocks(blocks);
            }
        };
        let ecb1 = |block: &mut Block<C>| ecb(core::slice::from_mut(block));
        let (blocks, tail) = Block::<C>::slice_as_chunks_mut(data);
        let partial = !tail.is_empty();

        // First ECB pass: PPP_j = E(L·α^(j-1) ⊕ P_j)
        self.mask_ecb(blocks);
        ecb(blocks);

        // Intermediate mixing
        let mut pad_m = pad::<C>(tail);
        let mut mp = t_star.clone();
        for ppp in blocks.iter() {
            xor_in::<C>(&mut mp, ppp);
        }
        if partial {
            xor_in::<C>(&mut mp, &pad_m);
        }
        let mut mm = mp.clone();
        if partial {
            ecb1(&mut mm);
        }
        let mut mc = mm.clone();
        ecb1(&mut mc);
        let mut m1 = mp.clone();
        xor_in::<C>(&mut m1, &mc);

        let mut m = m1.clone();
        let mut ccc_1 = mc.clone();
        xor_in::<C>(&mut ccc_1, t_star);
        // EME*: a fresh mask every n blocks, n being the block size in bits.
        let restart = 8 * C::BlockSize::USIZE;
        for (j, block) in blocks.iter_mut().enumerate().skip(1) {
            if j % restart == 0 {
                xor_in::<C>(block, &m1);
                m.clone_from(block);
                ecb1(block);
                xor_in::<C>(&mut m, block);
                xor_in::<C>(block, &m1);
            } else {
                m = mult_by_alpha(&m);
                xor_in::<C>(block, &m);
            }
            xor_in::<C>(&mut ccc_1, block);
        }
        if partial {
            for (c, k) in tail.iter_mut().zip(mm.iter()) {
                *c ^= k;
            }
            pad_m = pad::<C>(tail);
            xor_in::<C>(&mut ccc_1, &pad_m);
        }
        blocks[0].clone_from(&ccc_1);

        // Second ECB pass: C_j = E(CCC_j) ⊕ L·α^(j-1)
        ecb(blocks);
        self.mask_ecb(blocks);

        wipe!(pad_m, mp, mm, mc, m1, m, ccc_1);
        Ok(())
    }

    /// XORs `L·α^(j-1)`, `L = K_ECB`, into each block `j`.
    fn mask_ecb(&self, blocks: &mut [Block<C>]) {
        let mut l = self.k_ecb.clone();
        for block in blocks {
            xor_in::<C>(block, &l);
            l = mult_by_alpha(&l);
        }
        wipe!(l);
    }
}

fn xor_in<C: BlockSizeUser>(a: &mut Block<C>, b: &Block<C>) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

/// `data | 0x80 | 0x00...` for a partial block; all zeros for empty `data`.
fn pad<C: BlockSizeUser>(data: &[u8]) -> Block<C> {
    let mut block = Block::<C>::default();
    if !data.is_empty() {
        block[..data.len()].copy_from_slice(data);
        block[data.len()] = 0x80;
    }
    block
}
