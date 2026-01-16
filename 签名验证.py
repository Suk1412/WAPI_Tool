# Deterministic ECDSA (RFC6979) over WAPI ECC-192 (OID 1.2.156.11235.1.1.2.1)
# Pure-Python implementation: SHA-256 digest and ECDSA sign producing raw r||s (24+24 bytes).
# Note: Replace tbs_bytes and priv_hex with real values when using.
import binascii
import hashlib, hmac
from typing import Tuple

p = int("BDB6F4FE3E8B1D9E0DA8C0D46F4C318CEFE4AFE3B6B8551F", 16)
a = int("BB8E5E8FBC115E139FE6A814FE48AAA6F0ADA1AA5DF91985", 16)
b = int("1854BEBDC31B21B7AEFC80AB0ECD10D5B1B3308E6DBF11C1", 16)
gx = int("4AD5F7048DE709AD51236DE65E4D4B482C836DC6E4106640", 16)
gy = int("02BB3A02D4AAADACAE24817A4CA3A1B014B5270432DB27D2", 16)
n = int("BDB6F4FE3E8B1D9E0DA8C0D40FC962195DFAE76F56564677", 16)
G = (gx, gy)

def modinv(x: int, m: int) -> int:
    if x == 0:
        raise ZeroDivisionError("inverse of 0")
    # Extended Euclid
    a0, a1, r0, r1 = 1, 0, x % m, m
    while r1:
        q = r0 // r1
        r0, r1, a0, a1 = r1, r0 - q * r1, a1, a0 - q * a1
    return a0 % m

def point_add(P, Q):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P; x2, y2 = Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P == Q:
        lam = (3 * x1 * x1 + a) * modinv(2 * y1, p) % p
    else:
        lam = (y2 - y1) * modinv(x2 - x1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)

def scalar_mult(k: int, P):
    if k % n == 0 or P is None:
        return None
    if k < 0:
        return scalar_mult(-k, (P[0], (-P[1]) % p))
    result = None
    addend = P
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result

# RFC6979 helpers
def bits2int(b: bytes, qlen: int) -> int:
    i = int.from_bytes(b, 'big')
    blen = len(b) * 8
    if blen > qlen:
        i >>= (blen - qlen)
    return i

def int2octets(x: int, rolen: int) -> bytes:
    return x.to_bytes(rolen, 'big')

def bits2octets(b: bytes, q: int, qlen: int, rolen: int) -> bytes:
    z1 = bits2int(b, qlen)
    z2 = z1 - q if z1 >= q else z1
    return int2octets(z2, rolen)

def rfc6979_generate_k(priv: int, hash_bytes: bytes, q: int) -> int:
    qlen = q.bit_length()
    rolen = (qlen + 7) // 8
    h1 = hash_bytes
    V = b'\x01' * 32
    K = b'\x00' * 32
    priv_bytes = int2octets(priv, rolen)
    bx = priv_bytes + bits2octets(h1, q, qlen, rolen)
    K = hmac.new(K, V + b'\x00' + bx, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b'\x01' + bx, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        T = b''
        while len(T) < rolen:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T += V
        k = bits2int(T, qlen)
        if 1 <= k < q:
            return k
        K = hmac.new(K, V + b'\x00', hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()

def ecdsa_sign_raw(digest: bytes, priv: int) -> Tuple[int, int, bytes]:
    z = int.from_bytes(digest, 'big')
    q = n
    rolen = (q.bit_length() + 7) // 8
    assert rolen == 24, "expect 24 bytes for n"
    while True:
        k = rfc6979_generate_k(priv, digest, q)
        P = scalar_mult(k, G)
        if P is None:
            continue
        r = P[0] % q
        if r == 0:
            continue
        k_inv = modinv(k, q)
        s = (k_inv * (z + (priv * r) % q)) % q
        if s == 0:
            continue
        return r, s, r.to_bytes(rolen, 'big') + s.to_bytes(rolen, 'big')

def ecdsa_verify_raw(digest: bytes, signature: bytes, pub_point: Tuple[int,int]) -> bool:
    if len(signature) != 48:
        return False
    r = int.from_bytes(signature[:24], 'big')
    s = int.from_bytes(signature[24:], 'big')
    if not (1 <= r < n and 1 <= s < n):
        return False
    z = int.from_bytes(digest, 'big')
    w = modinv(s, n)
    u1 = (z * w) % n
    u2 = (r * w) % n
    P = point_add(scalar_mult(u1, G), scalar_mult(u2, pub_point))
    if P is None:
        return False
    return (P[0] % n) == r

def der_encode_signature(r: int, s: int) -> bytes:
    def encode_int(x: int) -> bytes:
        xb = x.to_bytes((x.bit_length() + 7) // 8 or 1, 'big')
        if xb[0] & 0x80:
            xb = b'\x00' + xb
        return b'\x02' + len(xb).to_bytes(1, 'big') + xb
    r_enc = encode_int(r)
    s_enc = encode_int(s)
    seq = r_enc + s_enc
    return b'\x30' + len(seq).to_bytes(1, 'big') + seq

def StrtoByte_Hex(data: str) -> bytes:
    """ 
        将16进制字符串转化为16进制字节流
    """
    import re
    import binascii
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

# Example
if __name__ == "__main__":
    Access_authentication_request_data = "040c23343704c503fb31d2fe3d3952dd4b0c4db0523c132dc3bcfe989920da3f84759f3b95ae42360a24219a06f0c0bdb6432e9ab7359316a6344f389502f76ed33104a77ec9ad5bac2bb338476663afc8d4bf9966c49b0c5784f03e4da4bfa3f71d5f822892516e7e76c92b7355a8205bf3d7000100aa305331143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310c300a060355040b0c033636363111300f06035504030c0861705f3032404145305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a58404153550201090001022430820220308201d4a00302010202010a300c06082a811cd7630101010500305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355301e170d3235313031313033323031325a170d3335313030393033323031325a305631143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310c300a060355040b0c033636363114301206035504030c0b5354415f30314041535545304a301406072a8648ce3d020106092a811cd76301010201033200045eed26359df60d17dc0c84609fd46e2b2676b76ace3ced1c9d1177e9dc0210bdfdb173a9a06b999368aba731ce38e2a5a381a53081a2301d0603551d0e041604144b9937f197d289b687352b8a3e328f9ae1a25db83081800603551d23047930778014f639eccba283ba6addecf6dad309199299a95e6aa154a452305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355820900ddb2e6c7b10540ca300c06082a811cd7630101010500033800303502190086761fd1d44f3b5f8d000dc0fc6eac92718f08fdf8ba102902184abaece391b9100b3e8a2dd5a00feba8f03fac19b64e455e01000b06092a811cd7630101020101007a0001003200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010010101000b06092a811cd763010102010030013cb6815ed3be8e928a7cbbc7d594fdee9e576c6888cbf947a832390fe6a5ad9ff9da07c43b6d572ec2d4710bc5ce9e"

    ASUE_Sign = -250
    AE_Sign = -490
    AS_Sign = -500
    Sign_len = ASUE_Sign

    # 使用 SHA-256 算法计算待签名数据的哈希值
    tbs_bytes = StrtoByte_Hex(Access_authentication_request_data[:Sign_len])
    digest = hashlib.sha256(tbs_bytes).digest()
    print("SHA-256:", digest.hex())

    # 使用客户端私钥和 WAPI-ECC-192 参数对哈希值进行签名
    priv_hex = "5caf475d34353431fef96f3e5d4310faea2df38c47ea87a9"  # placeholder
    # priv_hex = "8a7046b51415df6525363ae90f60ec442f7778f7f3021c03" # AE私钥
    # priv_hex = "bd1476f11c73ba1d643f0486acc5d3457ab2c72bc6c8dd68" # 临时私钥
    # priv_hex = "3c2cc366b76f9d0de35e687519837641957cf069c2086e0b" # AS私钥
    # priv_hex = "30340218574678c3a1a10c127052c9bdeda2bcd0ffc5bf5d73806e2302184e825a936b2d2839e6cba9539a34148688ce8437f57fdfec"
    priv = int(priv_hex, 16) % n
    print("digest:",digest)
    print("priv:",priv)
    
    # 使用私钥进行签名
    r, s, raw_sig = ecdsa_sign_raw(digest, priv)
    print("r:", hex(r))
    print("s:", hex(s))
    print("raw r||s (hex):", raw_sig.hex())
    
    pub = scalar_mult(priv, G)
    print(f"pub:{hex(pub[0]),hex(pub[1])}")
    ok = ecdsa_verify_raw(digest, raw_sig, pub)
    print("verify:", ok)

    # 使用 SHA-256 算法计算待签名数据的哈希值
    tbs_bytes = StrtoByte_Hex(Access_authentication_request_data[:Sign_len])
    digest = hashlib.sha256(tbs_bytes).digest()
    print("SHA-256:", digest.hex())
    # 签名结果
    raw_sig = StrtoByte_Hex(Access_authentication_request_data[-96:]) 
    print(f"raw_re:{raw_sig.hex()}")   
    # 使用公钥验证签名
    # pub2 = (0xaa7af178947ab3932a918cac220fe25aa42079a8e32d8c87, 0xbc81a160325aa2f66ba0937d64a118ca4a5a79debe6b8bae)
    # pub2 = (0x216ed7d9729f9ffbb00c59bcab8f35a7ad029e3c37a1a727, 0x42d22320f99494731ffa0cefc5fc506c7713365b6bd0dbe6)
    ok = ecdsa_verify_raw(digest, raw_sig, pub)
    print("verify:", ok)
  
