#!/usr/bin/env python3
# Generate ASUE Key Data (uncompressed EC public key 0x04||X||Y)
# Pure-Python ECC scalar multiplication (secp192r1 example)
# Replace curve parameters with WAPI curve if needed.

import os
import secrets
from math import ceil

# --------------------------
# Example curve parameters: secp192r1 (P-192) -- replace if WAPI uses different curve
# These are standard values for secp192r1 (OID 1.2.840.10045.3.1.1)
p  = 0xfffffffffffffffffffffffffffffffeffffffffffffffff  # prime
a  = 0xfffffffffffffffffffffffffffffffefffffffffffffffc
b  = 0x64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1
Gx = 0x188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012
Gy = 0x07192b95ffc8da78631011ed6b24cdd573f977a11e794811
n  = 0xffffffffffffffffffffffff99def836146bc9b1b4d22831   # order
# --------------------------

# Compute coordinate byte length (bytes needed to encode field element)
coord_len = ceil(p.bit_length() / 8)

# Modular inverse
def inv_mod(x, m):
    return pow(x, m-2, m)

# Point operations on short Weierstrass curve over prime field
O = None  # point at infinity represented as None

def is_on_curve(P):
    if P is None:
        return True
    x, y = P
    return (y*y - (x*x*x + a*x + b)) % p == 0

def point_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P != Q:
        lam = ((y2 - y1) * inv_mod(x2 - x1, p)) % p
    else:
        # point doubling
        lam = ((3 * x1 * x1 + a) * inv_mod(2 * y1, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)

def scalar_mult(k, P):
    # double-and-add
    if k % n == 0 or P is None:
        return None
    if k < 0:
        # k * P = -k * (-P)
        return scalar_mult(-k, (P[0], (-P[1]) % p))
    R = None
    Q = P
    while k:
        if k & 1:
            R = point_add(R, Q)
        Q = point_add(Q, Q)
        k >>= 1
    return R

def int_to_bytes_be(x, length):
    return x.to_bytes(length, 'big')

def generate_private_key():
    # generate d in [1, n-1]
    while True:
        d = secrets.randbelow(n)
        if d != 0:
            print(d,type(d))
            return d

def generate_keydata():
    d = generate_private_key()
    print(d,type(d))
    P = scalar_mult(d, (Gx, Gy))
    if P is None:
        raise RuntimeError("bad scalar produced infinity")
    x, y = P
    # sanity check
    assert is_on_curve((x,y))
    xb = int_to_bytes_be(x, coord_len)
    yb = int_to_bytes_be(y, coord_len)
    # uncompressed point format: 0x04 || X || Y
    keydata = b'\x04' + xb + yb
    return d, keydata

if __name__ == "__main__":
    d, keydata = generate_keydata()
    print("Private key d (hex):", hex(d))
    print("ASUE Key Data (hex):", keydata.hex())
    print("Length bytes:", len(keydata))
    # verify length for P-192 (should be 1 + 24 + 24 = 49)
    print("coord_len:", coord_len)
