#!/usr/bin/env python3
# Generate ASUE Key Data (uncompressed EC public key 0x04||X||Y)
# Pure-Python ECC scalar multiplication (secp192r1 example)
# Replace curve parameters with WAPI curve if needed.

import hashlib
import hmac
import os
import secrets
from math import ceil


p  = 0xBDB6F4FE3E8B1D9E0DA8C0D46F4C318CEFE4AFE3B6B8551F
a  = 0xBB8E5E8FBC115E139FE6A814FE48AAA6F0ADA1AA5DF91985
b  = 0x1854BEBDC31B21B7AEFC80AB0ECD10D5B1B3308E6DBF11C1
Gx = 0x4AD5F7048DE709AD51236DE65E4D4B482C836DC6E4106640
Gy = 0x02BB3A02D4AAADACAE24817A4CA3A1B014B5270432DB27D2
n  = 0xBDB6F4FE3E8B1D9E0DA8C0D40FC962195DFAE76F56564677

# Compute coordinate byte length (bytes needed to encode field element)
coord_len = ceil(p.bit_length() / 8)

# 曲线点类
class Point:
    def __init__(self, x, y):
        self.x = x
        self.y = y
    
    def is_infinite(self):
        return self.x is None and self.y is None

# 无穷点
INF = Point(None, None)

# Point operations on short Weierstrass curve over prime field
O = None  # point at infinity represented as None

def is_on_curve(P):
    if P is None:
        return False
    return (P.y*P.y - (P.x*P.x*P.x + a*P.x + b)) % p == 0

def inv_mod(x, m):
    return pow(x, m-2, m)

def point_add(P, Q):
    if P.is_infinite():
        return Q
    if Q.is_infinite():
        return P
    if P.x == Q.x and (P.y + Q.y) % p == 0:
        return None
    if P != Q:
        lam = ((Q.y - P.y) * inv_mod(Q.x - P.x, p)) % p
    else:
        # point doubling
        lam = ((3 * P.x * P.x + a) * inv_mod(2 * P.y, p)) % p
    Rx = (lam * lam - P.x - Q.x) % p
    Ry = (lam * (P.x - Rx) - P.y) % p
    return Point(Rx, Ry)

def scalar_mult(k, P):
    R = INF
    while k > 0:
        if k & 1:
            R = point_add(R, P)
        P = point_add(P, P)
        k >>= 1
    return R

def int_to_bytes_be(x, length):
    return x.to_bytes(length, 'big')

def generate_private_key():
    while True:
        d = secrets.randbelow(n)
        if d != 0:
            return d

def generate_keydata(private_key):
    d = private_key
    P = scalar_mult(d, Point(Gx, Gy))
    if P is None:
        raise RuntimeError("bad scalar produced infinity")
    # sanity check
    assert is_on_curve(P)
    xb = int_to_bytes_be(P.x, coord_len)
    yb = int_to_bytes_be(P.y, coord_len)
    keydata = b'\x04' + xb + yb
    return keydata

def parse_uncompressed_pubkey(hex_str):
    raw = bytes.fromhex(hex_str)
    assert raw[0] == 0x04
    coord_len = (len(raw)-1)//2
    x = int.from_bytes(raw[1:1+coord_len], "big")
    y = int.from_bytes(raw[1+coord_len:], "big")
    return Point(x, y)

# 计算临时私钥
def generate_ephemeral_private(n_val):
    """生成 1..n-1 范围的临时私钥 x"""
    while True:
        x = secrets.randbelow(n_val)
        if 1 <= x < n_val:
            return x
def BytetoStr_Hex(data: bytes) -> str:
    """ 
        将16进制字节流转化为16进制字符串
    """
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return "".join([hex(i)[2:].zfill(2) for i in data])
def StrtoByte_Hex(data: str) -> bytes:
    import re
    import binascii
    """ 
        将16进制字符串转化为16进制字节流
    """
    pattern = '^(0x)?[0-9a-fA-F]+$'
    match = re.match(pattern, data)
    if not match:
        raise ValueError("data must be 0x followed by hex digits")
    if data.startswith('0x'):
        data = data[2:]
    if len(data) % 2 == 1:
        data = '0' + data
    hex_data = binascii.a2b_hex(data)
    return hex_data
if __name__ == "__main__":
    # generate_ephemeral_private(n)

    AE_MAC = "dc:4e:f4:07:91:91"
    ASUE_MAC = "dc:4e:f4:01:45:d0"
    private_key_ASUE = "bd1476f11c73ba1d643f0486acc5d3457ab2c72bc6c8dd68"
    private_key_AE =   "25FBB32EFBEC6ECB1314332A026582DB7BE00C051CF2FA80"

    public_key_ASUE = generate_keydata(int(private_key_ASUE,16))
    public_key_AE = generate_keydata(int(private_key_AE,16))
    P1 = scalar_mult(int(private_key_ASUE,16), parse_uncompressed_pubkey(public_key_AE.hex()))
    P2 = scalar_mult(int(private_key_AE,16), parse_uncompressed_pubkey(public_key_ASUE.hex()))

    print(f"ASUE临时私钥:{private_key_ASUE}")
    print(f"ASUE临时公钥点:{public_key_ASUE}")
    print(f"ASUE临时公钥hex:{'04' + hex(int(BytetoStr_Hex(public_key_ASUE[1:25]),16))[2:] + hex(int(BytetoStr_Hex(public_key_ASUE[25:]),16))[2:]}")
    print(f"ASUE临时公钥int:{(int(BytetoStr_Hex(public_key_ASUE[1:25]),16),int(BytetoStr_Hex(public_key_ASUE[25:]),16))}")
    print(f"AE临时私钥:{private_key_AE}")
    print(f"AE临时公钥:{public_key_AE}",type(public_key_AE))
    print(f"AE临时公钥hex:{'04' + hex(int(BytetoStr_Hex(public_key_AE[1:25]),16))[2:] + hex(int(BytetoStr_Hex(public_key_AE[25:]),16))[2:]}")
    print(f"AE临时公钥int:{(int(BytetoStr_Hex(public_key_AE[1:25]),16),int(BytetoStr_Hex(public_key_AE[25:]),16))}")
    print(f"校验是否通过:{(P1.x == P2.x and P1.y == P2.y)}")


    private_key_ASUE = "bd1476f11c73ba1d643f0486acc5d3457ab2c72bc6c8dd68"
    public_key_AE = StrtoByte_Hex("044e27700c529a918e784bc0372c3b6165126867b3c979cc49080451de6dfef9d2a4837f2d0ffbdec8de1ba0a1f5ee383c")
    print(f"AE临时公钥:{public_key_AE}",type(public_key_AE))
    Z = scalar_mult(int(private_key_ASUE,16), parse_uncompressed_pubkey(public_key_AE.hex()))
    print(f"共享公钥点X:{Z.x.to_bytes(24, byteorder='big').hex()}")
    print(f"共享公钥点X:{Z.y.to_bytes(24, byteorder='big').hex()}")

    # A = 0x4cab08af7cea21c095d75d05801bc10358486c2c660bbe0d
    # B = 0x5a2da1c7acdea981edb029155c07c83bbd21bac2a8441259

    # A = 0xec13f5e6c7927132fc7371add44f121a11e8359feb34ad1b
    # B = 0x4eff47b89e6772ede7a2cd27679869df7c98d00177679837
    
    # ZZ = Point(A, B)
    # print(is_on_curve(ZZ))
    

    key = StrtoByte_Hex("ac22410c1a0fc0d6eb2b803f33bf0234b491171dab012cee")
    msg = StrtoByte_Hex("dc4ef4079191b07fb9402ae5a4a0179797e90265b8ac5ef59475e5460b4fdcb979390454bf04a1158b97a428759f3b95ae42360a24219a06f0c0bdb6432e9ab7359316a6344f389502f76ed362617365206b657920657870616e73696f6e20666f72206b657920616e64206164646974696f6e616c206e6f6e6365")
    BK = hmac.new(key, msg, hashlib.sha256).digest()
    # print(" ".join([BK[i:i+2] for i in range(0, len(BK[:16].hex()), 2)]))


    print(is_on_curve(Point(0x216ed7d9729f9ffbb00c59bcab8f35a7ad029e3c37a1a727,0x42d22320f99494731ffa0cefc5fc506c7713365b6bd0dbe6)))