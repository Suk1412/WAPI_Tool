

import os
import secrets
from math import ceil

D_ASUE = "5caf475d34353431fef96f3e5d4310faea2df38c47ea87a9"
D_AE =   "8a7046b51415df6525363ae90f60ec442f7778f7f3021c03"


# Q_ASUE = "04361a6d579ed7ed4d4733bad306f91aad3ae49ef38b58dd0a266e314338fd69f9bbd74737c538ff3ab6e336bbad9ca2d8"
# Q_AE  = "0484557c8ad91247d184f2afa6a738b009ba2f9aabfe71ff86afc1c3e8c261cf9cbc973524ee66215218639a699a3c913e"

Q_ASUE = "041e5863385f4be171b7e8e48fde2506cfef69a85890544239f0ddf2821df722e48f8d58e2bb60908df757f1d42eaacaf3"
Q_AE =   "0476b114b05fdd526d8e03e7ec4a3e351045540e76ef70678dc831ee7ea710dad59699295cd1d6c07e2d152beb25ea93f7"


# secp192r1 / prime192v1 曲线参数
p  = 0xfffffffffffffffffffffffffffffffeffffffffffffffff
a  = 0xfffffffffffffffffffffffffffffffefffffffffffffffc
b  = 0x64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1
# Base point G
Gx = 0x188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012
Gy = 0x07192b95ffc8da78631011ed6b24cdd573f977a11e794811

# 曲线点类
class Point:
    def __init__(self, x, y):
        self.x = x
        self.y = y
    
    def is_infinite(self):
        return self.x is None and self.y is None

# 无穷点
INF = Point(None, None)

def inv_mod(k, p):
    return pow(k, p-2, p)

# 点加
def point_add(P, Q):
    if P.is_infinite():
        return Q
    if Q.is_infinite():
        return P
    if P.x == Q.x and (P.y != Q.y or P.y == 0):
        return INF
    
    if P.x == Q.x:
        # 点倍加
        lam = (3 * P.x * P.x + a) * inv_mod(2 * P.y, p) % p
    else:
        # 普通加法
        lam = (Q.y - P.y) * inv_mod(Q.x - P.x, p) % p
    
    Rx = (lam * lam - P.x - Q.x) % p
    Ry = (lam * (P.x - Rx) - P.y) % p
    return Point(Rx, Ry)

# 标量乘
def scalar_mult(k, P):
    R = INF
    while k > 0:
        if k & 1:
            R = point_add(R, P)
        P = point_add(P, P)
        k >>= 1
    return R

# 解析未压缩公钥 04|X|Y
def parse_uncompressed_pubkey(hex_str):
    raw = bytes.fromhex(hex_str)
    assert raw[0] == 0x04
    coord_len = (len(raw)-1)//2
    x = int.from_bytes(raw[1:1+coord_len], "big")
    y = int.from_bytes(raw[1+coord_len:], "big")
    return Point(x, y)


# ===== 输入你的值 =====

D_ASUE = int(D_ASUE, 16)
D_AE   = int(D_AE, 16)

Q_ASUE_hex = Q_ASUE
Q_AE_hex   = Q_AE

Q_ASUE = parse_uncompressed_pubkey(Q_ASUE_hex)
Q_AE   = parse_uncompressed_pubkey(Q_AE_hex)

# 计算共享点
P1 = scalar_mult(D_AE, Q_ASUE)
P2 = scalar_mult(D_ASUE, Q_AE)

print("P1.x =", hex(P1.x))
print("P1.y =", hex(P1.y))

print("P2.x =", hex(P2.x))
print("P2.y =", hex(P2.y))

print("是否一致 =", (P1.x == P2.x and P1.y == P2.y))


from tinyec import registry
curve = registry.get_curve("secp192r1")
Q_ASUE = D_ASUE * curve.g

print("Private key d =", hex(D_ASUE))
print("Public key Qx =", hex(Q_ASUE.x))
print("Public key Qy =", hex(Q_ASUE.y))



def kd_hmac_sha256(bk: bytes, salt: bytes, label: bytes = None) -> bytes:
    """
    WAPI KD-HMAC-SHA256密钥导出函数
    """
    import hmac
    import hashlib
    # WAPI标准中的固定标签
    if label is None:
        label = b"pairwise key expansion for unicast and additional keys and nonce"
    # 构造输入数据
    input_data = salt + label
    # 执行HMAC-SHA256
    h = hmac.new(bk, input_data, hashlib.sha256)
    return h.digest()

# 使用BK、ADDID、N1、N2生成96字节的密钥材料
ADDID = b"\xdc\x4e\xf4\x07\x91\x91" + b"\xdc\x4e\xf4\x01\x45\xd0" 
N1 = b"\xe8\xea\x90\x47\x41\xc0\xec\x04\xe4\xf2\x2c\xfc\x6f\x92\x37\x12\x5c\x7f\x78\x9d\x90\x5a\xa8\x2c\x1f\x09\xe8\xc6\xc9\x49\x76\x13"
N2 = b"\xba\xab\x54\x88\xfb\x48\x66\x51\x4b\xd8\x4e\xb1\x14\x48\x65\x0c\xc3\x71\xde\xdf\x32\xc6\x31\x84\x73\xbc\x95\xf8\x65\xe6\xfd\x68"
salt = ADDID + N1 + N2
# key_material = kd_hmac_sha256(BK, salt)

# 验证输出长度应为96字节
# assert len(key_material) == 96, f"预期96字节，实际得到{len(key_material)}字节"