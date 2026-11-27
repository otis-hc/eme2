"""Verifies the GF(2^n) reduction polynomials in src/gf.rs.

For each n it checks that x^n + POLY(x) is irreducible (Rabin's test) and
primitive (x has order 2^n - 1), and that it is the lexicographically first
primitive pentanomial: the EME* paper's rule (Section 2, "Finite fields").
Primitivity needs the prime factors of 2^n - 1 = F_0 * ... * F_{log2(n)-1},
the Fermat numbers below F_10, which are all completely factored.

Requires sympy (for primality of the factors). Run: python3 -I tools/check_poly.py
"""
from sympy import isprime

POLYS = {128: 0x87, 256: 0x425, 512: 0x125, 1024: 0xC00201}

# Published small factors; the cofactor is derived and everything is re-checked.
FERMAT_FACTORS = {
    5: [641, 6700417],
    6: [274177, 67280421310721],
    7: [59649589127497217, 5704689200685129054721],
    8: [1238926361552897],
    9: [2424833, 7455602825647884208337395736200454918783366342657],
}


def mersenne_prime_factors(n):
    primes = []
    for k in range(n.bit_length() - 1):
        rest = 2 ** (2**k) + 1
        for p in FERMAT_FACTORS.get(k, []):
            assert rest % p == 0
            rest //= p
            primes.append(p)
        if rest != 1:
            primes.append(rest)
    assert all(isprime(p) for p in primes)
    product = 1
    for p in primes:
        product *= p
    assert product == 2**n - 1
    return primes


def clmul(a, b):
    r = 0
    while b:
        low = b & -b
        r ^= a << (low.bit_length() - 1)
        b ^= low
    return r


def square(a):
    return int("0".join(bin(a)[2:]), 2)


def reducer(n, poly):
    mask = (1 << n) - 1

    def reduce(t):
        while t >> n:
            t = (t & mask) ^ clmul(t >> n, poly)
        return t

    return reduce


def x_pow(e, reduce):
    r, base = 1, 2
    while e:
        if e & 1:
            r = reduce(clmul(r, base))
        base = reduce(square(base))
        e >>= 1
    return r


def x_pow_2k(k, reduce):
    t = 2
    for _ in range(k):
        t = reduce(square(t))
    return t


def poly_gcd(a, b):
    while b:
        while a.bit_length() >= b.bit_length():
            a ^= b << (a.bit_length() - b.bit_length())
        a, b = b, a
    return a


def is_irreducible(n, poly):
    """Rabin's test, for n a power of two."""
    reduce = reducer(n, poly)
    if x_pow_2k(n, reduce) != 2:
        return False
    return poly_gcd(x_pow_2k(n // 2, reduce) ^ 2, (1 << n) | poly) == 1


def is_primitive(n, poly, primes):
    reduce = reducer(n, poly)
    return all(x_pow((2**n - 1) // q, reduce) != 1 for q in primes)


def first_primitive_pentanomial(n, primes):
    # No trinomial of degree 8k is irreducible (Swan), so pentanomials are minimal.
    for a in range(3, n):
        for b in range(2, a):
            for c in range(1, b):
                poly = (1 << a) | (1 << b) | (1 << c) | 1
                if is_irreducible(n, poly) and is_primitive(n, poly, primes):
                    return poly
    return None


def main():
    p8 = mersenne_prime_factors(8)
    assert is_irreducible(8, 0x1B) and not is_primitive(8, 0x1B, p8)  # AES field
    assert is_irreducible(8, 0x1D) and is_primitive(8, 0x1D, p8)

    for n, poly in POLYS.items():
        primes = mersenne_prime_factors(n)
        ok = is_irreducible(n, poly) and is_primitive(n, poly, primes)
        first = first_primitive_pentanomial(n, primes)
        print(f"n={n:4} poly={poly:#x} primitive={ok} lexicographically_first={first == poly}")
        assert ok and first == poly


if __name__ == "__main__":
    main()
