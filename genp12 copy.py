#!/usr/bin/env python3
"""
ASUE: 构造 Access Authentication Request（示例）
- 选择/加载证书（可选）
- 生成临时私钥 x，计算临时公钥 x*P (非压缩 0x04||X||Y)
- 生成 32 字节随机 NASUE
- 打包成示意性的 WAI Access Authentication Request payload（hex 输出）

注意：曲线参数请根据实际设备 OID 替换为正确的那条 ECC-192 参数。
"""

import secrets
import os
import sys
from math import ceil

# -------------------------
# 可替换曲线参数（示例：WAPI / ECC-192 风格参数）
# 如果你有设备的精确曲线参数（p,a,b,Gx,Gy,n），请替换这里的值。
# 下面是一组常见示例参数（请以设备/规范为准）
p  = 0xBDB6F4FE3E8B1D9E0DA8C0D46F4C318CEFE4AFE3B6B8551F
a  = 0xBB8E5E8FBC115E139FE6A814FE48AAA6F0ADA1AA5DF91985
b  = 0x1854BEBDC31B21B7AEFC80AB0ECD10D5B1B3308E6DBF11C1
Gx = 0x4AD5F7048DE709AD51236DE65E4D4B482C836DC6E4106640
Gy = 0x02BB3A02D4AAADACAE24817A4CA3A1B014B5270432DB27D2
n  = 0xBDB6F4FE3E8B1D9E0DA8C0D40FC962195DFAE76F56564677

# -------------------------
# 如果你确定设备使用 WAPI GM/T ECC-192，请把上面参数替换成 GM/T 给出的参数。

# ---------- ECC 基础运算（短 Weierstrass） ----------
class Point:
    __slots__ = ("x","y")
    def __init__(self, x, y):
        self.x = x
        self.y = y
    def is_infinite(self):
        return self.x is None and self.y is None
    def __repr__(self):
        if self.is_infinite():
            return "<INF>"
        return "Point(x=%#x, y=%#x)" % (self.x, self.y)

INF = Point(None, None)

def inv_mod(x, m):
    return pow(x, m-2, m)

def is_on_curve(P):
    if P is None or P.is_infinite():
        return True
    return (P.y * P.y - (P.x * P.x * P.x + a * P.x + b)) % p == 0

def point_add(P, Q):
    if P is None or P.is_infinite():
        return Q
    if Q is None or Q.is_infinite():
        return P
    if P.x == Q.x:
        if (P.y + Q.y) % p == 0:
            return INF
    if P.x != Q.x:
        lam = ((Q.y - P.y) * inv_mod((Q.x - P.x) % p, p)) % p
    else:
        if P.y == 0:
            return INF
        lam = ((3 * P.x * P.x + a) * inv_mod((2 * P.y) % p, p)) % p
    Rx = (lam * lam - P.x - Q.x) % p
    Ry = (lam * (P.x - Rx) - P.y) % p
    return Point(Rx, Ry)

def scalar_mult(k, P):
    if P is None or P.is_infinite() or k % n == 0:
        return INF
    R = INF
    Q = P
    while k > 0:
        if k & 1:
            R = point_add(R, Q)
        Q = point_add(Q, Q)
        k >>= 1
    return R

# ---------- 工具函数 ----------
def int_to_bytes_be(x, length):
    return x.to_bytes(length, 'big')

def coord_len_from_p(p_val):
    return ceil(p_val.bit_length() / 8)

def mac_hex_print(b: bytes):
    return b.hex()

# ---------- 证书选择/加载（示意） ----------
def load_certificate_bytes(cert_path: str):
    """
    从文件加载证书原始字节（支持 PEM 或 DER）
    返回 DER 字节
    """
    if not cert_path:
        return None
    with open(cert_path, "rb") as f:
        data = f.read()
    # 如果是 PEM（以 -----BEGIN 开头），strip PEM header/footer
    if data.startswith(b"-----BEGIN"):
        # 找到 base64 内容并解码
        import re, base64
        b64 = b"".join(re.findall(b"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", data, flags=re.S))
        if not b64:
            # 尝试更宽松的提取
            lines = [line.strip() for line in data.splitlines() if b"-----" not in line]
            b64 = b"".join(lines)
        try:
            der = base64.b64decode(b64)
            return der
        except Exception as e:
            print("PEM decode failed:", e)
            return data
    else:
        # 已经是 DER
        return data

# ---------- 主要流程：生成临时私钥、公钥、随机数，并构造请求包 ----------
def generate_ephemeral_private(n_val):
    """生成 1..n-1 范围的临时私钥 x"""
    while True:
        x = secrets.randbelow(n_val)
        if 1 <= x < n_val:
            return x

def public_key_uncompressed_bytes_from_point(P, coord_len):
    xb = int_to_bytes_be(P.x, coord_len)
    yb = int_to_bytes_be(P.y, coord_len)
    return b'\x04' + xb + yb

def build_access_auth_request_payload(asue_cert_der: bytes,
                                     ephemeral_pub: bytes,
                                     nasue: bytes,
                                     additional_identity: bytes = None):
    """
    构造一个示意性的 Access Authentication Request payload
    字段示例（按常见 WAI 结构顺序）：
      - Flag (1 byte)
      - ASUE Key Data Length (1 byte) + Key Data (49 bytes)
      - ASUE Challenge Length (1 byte = 32) + NASUE (32 bytes)
      - Certificate Length (2 bytes BE) + Certificate DER (可选)
      - (可附加 Identity/ID 信息)
    真实实现会更复杂且有 ASN.1 包装；此处只是示意易于调试。
    """
    parts = []
    # Flag
    parts.append(b'\x00')  # flag = 0
    # Key data (uncompressed) - length + content
    parts.append(len(ephemeral_pub).to_bytes(1, 'big'))
    parts.append(ephemeral_pub)
    # NASUE
    parts.append(len(nasue).to_bytes(1, 'big'))
    parts.append(nasue)
    # Certificate (if present)
    if asue_cert_der:
        parts.append(len(asue_cert_der).to_bytes(2, 'big'))
        parts.append(asue_cert_der)
    else:
        parts.append((0).to_bytes(2, 'big'))
    # additional identity bytes (可选)
    if additional_identity:
        parts.append(len(additional_identity).to_bytes(2, 'big'))
        parts.append(additional_identity)
    else:
        parts.append((0).to_bytes(2, 'big'))

    return b''.join(parts)

# ---------- 主示例函数 ----------
def create_access_auth_request(cert_path: str = None):
    # 1) 证书选择/加载（示意）
    asue_cert_der = None
    if cert_path and os.path.exists(cert_path):
        asue_cert_der = load_certificate_bytes(cert_path)
        print("Loaded certificate, len =", len(asue_cert_der))
    else:
        print("No certificate provided or file not found; proceeding without embedding cert in payload")

    # 2) 产生临时私钥 x
    x = generate_ephemeral_private(n)
    print("Ephemeral private x (hex):", hex(x))

    # 3) 计算临时公钥 Q = x*P
    baseP = Point(Gx, Gy)
    Q = scalar_mult(x, baseP)
    if Q is None or Q.is_infinite():
        raise RuntimeError("Generated ephemeral public is point at infinity (bad scalar)")

    # 4) 生成 NASUE（32 bytes）
    nasue = secrets.token_bytes(32)

    # 5) 把公钥序列化为非压缩格式
    coord_len = coord_len_from_p(p)
    pub_bytes = public_key_uncompressed_bytes_from_point(Q, coord_len)

    # 6) 构造 payload（示意）
    payload = build_access_auth_request_payload(asue_cert_der, pub_bytes, nasue)

    # 7) 输出用于发送的报文（示意）
    print("ASUE ephemeral public (uncompressed) hex:", pub_bytes.hex())
    print("NASUE (32 bytes) hex:", nasue.hex())
    print("Payload length:", len(payload))
    print("Payload hex (prefix 256 chars):", payload.hex()[:256])

    return {
        "private_x": x,
        "pub_bytes": pub_bytes,
        "nasue": nasue,
        "cert_der": asue_cert_der,
        "payload": payload
    }

# ---------- CLI ----------
if __name__ == "__main__":
    cert_path = "/home/wx/Documents/CPE_cert/STA_01_STA/STA_01_STA.cer"
    if len(sys.argv) >= 2:
        cert_path = sys.argv[1]

    res = create_access_auth_request(cert_path=cert_path)

    # 示例：把 payload 写入文件以便用 scapy/raw socket 等工具发送
    out_file = "asue_access_auth_req.bin"
    with open(out_file, "wb") as f:
        f.write(res["payload"])
    print("Wrote payload to", out_file)
