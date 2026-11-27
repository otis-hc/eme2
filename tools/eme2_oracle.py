"""EME2-AES oracle for tests/kat/vectors.txt.

Line-by-line transcription of eme2-ref.c, the IEEE 1619.2 reference code by
Halevi and Finney (https://github.com/rfjakob/crypto1619), with AES from the
`cryptography` package. It shares no code with the crate. Emits random KATs:
    <key_hex> <ad_hex or -> <pt_hex> <ct_hex>

Run: python3 -I tools/eme2_oracle.py > tests/kat/vectors.txt
"""
import os
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def aes(key, block, enc):
    c = Cipher(algorithms.AES(key), modes.ECB())
    ctx = c.encryptor() if enc else c.decryptor()
    return ctx.update(block) + ctx.finalize()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def mult_by_alpha(x):
    y = bytearray(16)
    for i in range(16):
        y[i] = (2 * x[i]) % 256
        if i > 0 and x[i - 1] > 127:
            y[i] = (y[i] + 1) % 256
    if x[15] > 127:
        y[0] ^= 0x87
    return bytes(y)


def pad(b):
    return b if len(b) == 16 else b + b"\x80" + b"\x00" * (15 - len(b))


def hash_tweak(t, k1, k3):
    if not t:
        return aes(k1, k3, True)
    r = (len(t) + 15) // 16
    out = bytes(16)
    k3i = mult_by_alpha(k3)
    for i in range(r - 1):
        tt = xor(t[16 * i:16 * i + 16], k3i)
        out = xor(out, xor(aes(k1, tt, True), k3i))
        k3i = mult_by_alpha(k3i)
    last = t[16 * (r - 1):]
    if len(t) % 16:
        last = pad(last)
        k3i = mult_by_alpha(k3i)
    out = xor(out, xor(aes(k1, xor(last, k3i), True), k3i))
    return out


def eme2(key, t, p, enc):
    assert len(key) in (48, 64) and len(p) >= 16
    k3, k2, k1 = key[:16], key[16:32], key[32:]
    m = (len(p) + 15) // 16
    len_pm = (len(p) - 1) % 16 + 1
    blk = [p[16 * i:16 * i + 16] for i in range(m)]  # 0-based: blk[i] = P_{i+1}
    ts = hash_tweak(t, k1, k3)

    ppp = [None] * m
    l = k2
    for i in range(m - 1):
        ppp[i] = aes(k1, xor(blk[i], l), enc)
        l = mult_by_alpha(l)
    if len_pm < 16:
        ppp[m - 1] = pad(blk[m - 1])
    else:
        ppp[m - 1] = aes(k1, xor(blk[m - 1], l), enc)

    mp = ts
    for b in ppp:
        mp = xor(mp, b)
    if len_pm < 16:
        mm = aes(k1, mp, enc)
        mc = aes(k1, mm, enc)
    else:
        mc = aes(k1, mp, enc)
    mc1 = mc
    m1 = xor(mp, mc)
    mask = m1

    ccc = [None] * m
    for i in range(2, m):  # 1-based i = 2..m-1
        if (i - 1) % 128 > 0:
            mask = mult_by_alpha(mask)
            ccc[i - 1] = xor(ppp[i - 1], mask)
        else:
            x = xor(ppp[i - 1], m1)
            y = aes(k1, x, enc)
            mask = xor(x, y)
            ccc[i - 1] = xor(y, m1)
    c_m = None
    if len_pm < 16:
        c_m = xor(blk[m - 1], mm[:len_pm])
        ccc[m - 1] = pad(c_m)
    elif m > 1 and (m - 1) % 128 > 0:
        mask = mult_by_alpha(mask)
        ccc[m - 1] = xor(ppp[m - 1], mask)
    elif m > 1:
        ccc[m - 1] = xor(aes(k1, xor(ppp[m - 1], m1), enc), m1)

    c1 = xor(mc1, ts)
    for b in ccc[1:]:
        c1 = xor(c1, b)
    ccc[0] = c1

    out = []
    l = k2
    for i in range(m - 1):
        out.append(xor(aes(k1, ccc[i], enc), l))
        l = mult_by_alpha(l)
    out.append(c_m if len_pm < 16 else xor(aes(k1, ccc[m - 1], enc), l))
    return b"".join(out)


def main():
    # (key length, plaintext length, associated-data length)
    cases = [
        (48, 16, 0), (64, 16, 0), (48, 17, 1), (64, 31, 15), (48, 32, 16),
        (64, 33, 17), (48, 47, 32), (64, 48, 33), (48, 64, 5), (64, 100, 64),
        (64, 2047, 0), (64, 2048, 16), (48, 2064, 3), (64, 2065, 40),
        (64, 4112, 0), (48, 4113, 7),
    ]
    for kl, pl, al in cases:
        key, ad, pt = os.urandom(kl), os.urandom(al), os.urandom(pl)
        ct = eme2(key, ad, pt, True)
        assert eme2(key, ad, ct, False) == pt
        print(key.hex(), ad.hex() or "-", pt.hex(), ct.hex())


if __name__ == "__main__":
    sys.exit(main())
