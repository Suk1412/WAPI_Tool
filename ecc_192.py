import hashlib
import hmac
from typing import Tuple
import secrets
from math import ceil
import struct


default_ecc_table = {
    'p' : 'bdb6f4fe3e8b1d9e0da8c0d46f4c318cefe4afe3b6b8551f',
    'a' : 'bb8e5e8fbc115e139fe6a814fe48aaa6f0ada1aa5df91985',
    'b' : '1854bebdc31b21b7aefc80ab0ecd10d5b1b3308e6dbf11c1',
    'gx': '4AD5F7048DE709AD51236DE65E4D4B482C836DC6E4106640',
    'gy': '02BB3A02D4AAADACAE24817A4CA3A1B014B5270432DB27D2',
    'n' : 'bdb6f4fe3e8b1d9e0da8c0d40fc962195dfae76f56564677',
}

class CryptoECC192(object):    
    def __init__(self):
        self.p = int(default_ecc_table['p'],16)
        self.a = int(default_ecc_table['a'],16)
        self.b = int(default_ecc_table['b'],16)
        self.gx = int(default_ecc_table['gx'],16)
        self.gy = int(default_ecc_table['gy'],16)
        self.n = int(default_ecc_table['n'],16)
        self.G = (self.gx, self.gy)
    
    def bits2int(self,b: bytes, qlen: int) -> int:
        i = int.from_bytes(b, 'big')
        blen = len(b) * 8
        if blen > qlen:
            i >>= (blen - qlen)
        return i
    def int2octets(self, x: int, rolen: int) -> bytes:
        return x.to_bytes(rolen, 'big')
    
    def bits2octets(self,b: bytes, q: int, qlen: int, rolen: int) -> bytes:
        z1 = self.bits2int(b, qlen)
        z2 = z1 - q if z1 >= q else z1
        return self.int2octets(z2, rolen)

    def rfc6979_generate_k(self,priv: int, hash_bytes: bytes, q: int) -> int:
        qlen = q.bit_length()
        rolen = (qlen + 7) // 8
        h1 = hash_bytes
        V = b'\x01' * 32
        K = b'\x00' * 32
        priv_bytes = self.int2octets(priv, rolen)
        bx = priv_bytes + self.bits2octets(h1, q, qlen, rolen)
        K = hmac.new(K, V + b'\x00' + bx, hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()
        K = hmac.new(K, V + b'\x01' + bx, hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()
        while True:
            T = b''
            while len(T) < rolen:
                V = hmac.new(K, V, hashlib.sha256).digest()
                T += V
            k = self.bits2int(T, qlen)
            if 1 <= k < q:
                return k
            K = hmac.new(K, V + b'\x00', hashlib.sha256).digest()
            V = hmac.new(K, V, hashlib.sha256).digest()

    def modinv(self,x: int, m: int) -> int:
        if x == 0:
            raise ZeroDivisionError("inverse of 0")
        # Extended Euclid
        a0, a1, r0, r1 = 1, 0, x % m, m
        while r1:
            q = r0 // r1
            r0, r1, a0, a1 = r1, r0 - q * r1, a1, a0 - q * a1
        return a0 % m

    def point_add(self, P, Q):
        if P is None: return Q
        if Q is None: return P
        x1, y1 = P; x2, y2 = Q
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if P == Q:
            lam = (3 * x1 * x1 + self.a) * self.modinv(2 * y1, self.p) % self.p
        else:
            lam = (y2 - y1) * self.modinv(x2 - x1, self.p) % self.p
        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def scalar_mult(self,k: int, P):
        if k % self.n == 0 or P is None:
            return None
        if k < 0:
            return self.scalar_mult(-k, (P[0], (-P[1]) % self.p))
        result = None
        addend = P
        while k:
            if k & 1:
                result = self.point_add(result, addend)
            addend = self.point_add(addend, addend)
            k >>= 1
        return result

    def ecdsa_sign_raw(self, digest: bytes, priv: int) -> Tuple[int, int, bytes]:
        z = int.from_bytes(digest, 'big')
        q = self.n
        rolen = (q.bit_length() + 7) // 8
        assert rolen == 24, "expect 24 bytes for n"
        while True:
            k = self.rfc6979_generate_k(priv, digest, q)
            P = self.scalar_mult(k, self.G)
            if P is None:
                continue
            r = P[0] % q
            if r == 0:
                continue
            k_inv = self.modinv(k, q)
            s = (k_inv * (z + (priv * r) % q)) % q
            if s == 0:
                continue
            return r, s, r.to_bytes(rolen, 'big') + s.to_bytes(rolen, 'big')
 
    def ecdsa_verify_raw(self,digest: bytes, signature: bytes, pub_point: Tuple[int,int]) -> bool:
        if len(signature) != 48:
            return False
        r = int.from_bytes(signature[:24], 'big')
        s = int.from_bytes(signature[24:], 'big')
        if not (1 <= r < self.n and 1 <= s < self.n):
            return False
        z = int.from_bytes(digest, 'big')
        w = self.modinv(s, self.n)
        u1 = (z * w) % self.n
        u2 = (r * w) % self.n
        print(f"u1:{u1},u2:{u2}")
        print(f"pub_point:{pub_point}")
        P = self.point_add(self.scalar_mult(u1, self.G), self.scalar_mult(u2, pub_point))
        if P is None:
            return False
        return (P[0] % self.n) == r
    
# 曲线点类
class Point:
    def __init__(self, x, y):
        self.x = x
        self.y = y
    
    def is_infinite(self):
        return self.x is None and self.y is None
INF = Point(None, None)

class CryptoNegotiation(object):    
    def __init__(self):
        self.p = int(default_ecc_table['p'],16)
        self.a = int(default_ecc_table['a'],16)
        self.b = int(default_ecc_table['b'],16)
        self.gx = int(default_ecc_table['gx'],16)
        self.gy = int(default_ecc_table['gy'],16)
        self.n = int(default_ecc_table['n'],16)
        self.G = (self.gx, self.gy)
        self.coord_len = ceil(self.p.bit_length() / 8)

    def is_on_curve(self,P):
        if P is None:
            return True
        return (P.y*P.y - (P.x*P.x*P.x + self.a*P.x + self.b)) % self.p == 0

    def inv_mod(self,x, m):
        return pow(x, m-2, m)

    def point_add(self, P, Q):
        if P.is_infinite():
            return Q
        if Q.is_infinite():
            return P
        if P.x == Q.x and (P.y + Q.y) % self.p == 0:
            return INF
        if P != Q:
            lam = ((Q.y - P.y) * self.inv_mod(Q.x - P.x, self.p)) % self.p
        else:
            # point doubling
            lam = ((3 * P.x * P.x + self.a) * self.inv_mod(2 * P.y, self.p)) % self.p
        Rx = (lam * lam - P.x - Q.x) % self.p
        Ry = (lam * (P.x - Rx) - P.y) % self.p
        return Point(Rx, Ry)

    def scalar_mult(self,k, P):
        R = INF
        while k > 0:
            if k & 1:
                R = self.point_add(R, P)
            P = self.point_add(P, P)
            k >>= 1
        return R

    def int_to_bytes_be(self,x, length):
        return x.to_bytes(length, 'big')

    def generate_private_key(self):
        while True:
            d = secrets.randbelow(self.n)
            if d != 0:
                return d

    def generate_keydata(self,private_key):
        d = private_key
        P = self.scalar_mult(d, Point(self.gx, self.gy))
        if P is None:
            raise RuntimeError("bad scalar produced infinity")
        # sanity check
        assert self.is_on_curve(P)
        xb = self.int_to_bytes_be(P.x, self.coord_len)
        yb = self.int_to_bytes_be(P.y, self.coord_len)
        keydata = b'\x04' + xb + yb
        return keydata

    def parse_uncompressed_pubkey(self,hex_str):
        raw = bytes.fromhex(hex_str)
        assert raw[0] == 0x04
        coord_len = (len(raw)-1)//2
        x = int.from_bytes(raw[1:1+coord_len], "big")
        y = int.from_bytes(raw[1+coord_len:], "big")
        return Point(x, y)

    def mac_str_to_bytes(self,mac: str) -> bytes:
        """'dc:4e:f4:07:91:90' -> b'\\xdc\\x4e\\xf4\\x07\\x91\\x90'"""
        return bytes.fromhex(mac.replace(":", "").replace("-", ""))

    def derive_BK(self,Z ,ADDID):
        Zx = Z.x
        Zy = Z.y
        Zx_bytes = Zx.to_bytes(self.coord_len, "big")
        Zy_bytes = Zy.to_bytes(self.coord_len, "big")
        Z_bytes  = Zx_bytes + Zy_bytes
        # input_data = self.mac_str_to_bytes(AE_MAC) + self.mac_str_to_bytes(ASUE_MAC)   
        BK = hmac.new(Z_bytes, ADDID, hashlib.sha256).digest()
        return BK

    # 计算临时私钥
    def generate_ephemeral_private(self,n_val):
        """生成 1..n-1 范围的临时私钥 x"""
        while True:
            x = secrets.randbelow(n_val)
            if 1 <= x < n_val:
                return x

    def hmac_sha256(self,key: bytes, text: bytes, digest_length: int = 32) -> bytes:
        """
        计算HMAC-SHA256哈希值
        
        Args:
            text: 要计算哈希的文本数据（bytes类型）
            key: 密钥（bytes类型）
            digest_length: 输出哈希的长度（默认32字节，即256位）
        
        Returns:
            计算得到的HMAC-SHA256哈希值（bytes类型）
        
        Raises:
            ValueError: 如果digest_length大于32
        """
        if digest_length > 32:
            raise ValueError("digest_length cannot exceed 32 for SHA256")
        
        h = hmac.new(key, text, hashlib.sha256)
        return h.digest()[:digest_length]

    
    def kd_hmac_sha256(self,key: bytes, countent: bytes, label:bytes, required_length: int) -> bytes:
        if required_length <= 0:
            raise ValueError("length must be greater than 0")  
        SHA256_DIGEST_SIZE = 32
        output = bytearray()
        current_text = countent + label
        while required_length > 0:
            # 计算当前轮次的HMAC-SHA256
            digest_size = min(SHA256_DIGEST_SIZE, required_length)
            digest = self.hmac_sha256(key, current_text, digest_size)
            # 添加到输出结果
            output.extend(digest)
            # 更新下一轮的输入文本（使用当前轮的输出作为下一轮的输入）
            current_text = digest
            # 更新剩余需要生成的长度\x
            required_length -= digest_size
        return bytes(output)

    def StrtoByte_Hex(self,data: str) -> bytes:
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
    
if __name__ == "__main__":
    # A = CryptoECC192()
    # k = 0xbd1476f11c73ba1d643f0486acc5d3457ab2c72bc6c8dd68
    # G = (1834968487600647824514410140269064362459199060214757221952,66972603455005182691778320537844117786519722001186891730)
    # for k in [1,2,3,10,100]:
    #     R = A.scalar_mult(k,G)
    #     # print(hex(R[0]),hex(R[1]))



    # sign_data = bytes.fromhex('0400b07acc83b36b8248850b5858e2fccdba7e1499d6a997d05b6db36d84e2b71b759f3b95ae42360a24219a06f0c0bdb6432e9ab7359316a6344f389502f76ed33104a77ec9ad5bac2bb338476663afc8d4bf9966c49b0c5784f03e4da4bfa3f71d5f822892516e7e76c92b7355a8205bf3d7000100aa305331143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310c300a060355040b0c033636363111300f06035504030c0861705f3032404145305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a58404153550201090001022430820220308201d4a00302010202010a300c06082a811cd7630101010500305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355301e170d3235313031313033323031325a170d3335313030393033323031325a305631143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310c300a060355040b0c033636363114301206035504030c0b5354415f30314041535545304a301406072a8648ce3d020106092a811cd76301010201033200045eed26359df60d17dc0c84609fd46e2b2676b76ace3ced1c9d1177e9dc0210bdfdb173a9a06b999368aba731ce38e2a5a381a53081a2301d0603551d0e041604144b9937f197d289b687352b8a3e328f9ae1a25db83081800603551d23047930778014f639eccba283ba6addecf6dad309199299a95e6aa154a452305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355820900ddb2e6c7b10540ca300c06082a811cd7630101010500033800303502190086761fd1d44f3b5f8d000dc0fc6eac92718f08fdf8ba102902184abaece391b9100b3e8a2dd5a00feba8f03fac19b64e455e01000b06092a811cd76301010201')

    # sign_data = bytes.fromhex('049a0b07fb7061b9c128046b74e5a2dd5e6530e3a9200caea8994c861ce881c182759f3b95ae42360a24219a06f0c0bdb6432e9ab7359316a6344f389502f76ed33104361a6d579ed7ed4d4733bad306f91aad3ae49ef38b58dd0a266e314338fd69f9bbd74737c538ff3ab6e336bbad9ca2d8000100aa305331143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310c300a060355040b0c033636363111300f06035504030c0861705f3032404145305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a58404153550201090001022430820220308201d4a00302010202010a300c06082a811cd7630101010500305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355301e170d3235313031313033323031325a170d3335313030393033323031325a305631143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310c300a060355040b0c033636363114301206035504030c0b5354415f30314041535545304a301406072a8648ce3d020106092a811cd76301010201033200045eed26359df60d17dc0c84609fd46e2b2676b76ace3ced1c9d1177e9dc0210bdfdb173a9a06b999368aba731ce38e2a5a381a53081a2301d0603551d0e041604144b9937f197d289b687352b8a3e328f9ae1a25db83081800603551d23047930778014f639eccba283ba6addecf6dad309199299a95e6aa154a452305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355820900ddb2e6c7b10540ca300c06082a811cd7630101010500033800303502190086761fd1d44f3b5f8d000dc0fc6eac92718f08fdf8ba102902184abaece391b9100b3e8a2dd5a00feba8f03fac19b64e455e01000b06092a811cd76301010201')
    # as_private_key = "b394097480ca551354203f9329039e81cdb7c68b5aa019aa"
    # ae_private_key = "8a7046b51415df6525363ae90f60ec442f7778f7f3021c03"
    # asue_private_key = "5caf475d34353431fef96f3e5d4310faea2df38c47ea87a9"
    # private_key = ae_private_key
    # digest = hashlib.sha256(sign_data).digest()
    # priv = int(private_key, 16) % int(default_ecc_table['n'], 16)
    # A = CryptoECC192()
    # r, s, raw_sig = A.ecdsa_sign_raw(digest, priv)
    # data = raw_sig
    # print(data.hex())

    """626a63be95357b3408924d49eb90aead"""
    all_wai_data= bytes.fromhex("000000dc4ef4079190103c596cd23a5c365c365c365c365c365c365c365c395c365c365c365c365c365c365c365c3610626a63be95357b3408924d49eb90aead171588028246bb6775e8baa29d6e7843102bf959")
    Algo = CryptoNegotiation()
    addid = bytes.fromhex("dc4ef4079190103c596cd23a")
    password = b"password"
    countent = b""
    bk_label = b"preshared key expansion for authentication and key negotiation"
    print(f"计算BK需要用到的Key:{password}")
    BK = Algo.kd_hmac_sha256(password, countent, bk_label, 16)

    print(f"计算BK用到的内容:{bk_label.hex()}")
    print(f"BK结果:{BK.hex()},{len(BK)}")
    context = addid
    BKID = Algo.kd_hmac_sha256(BK, context, b"", 16)
    print(f"BKID结果:{BKID.hex()},{len(BKID)}")

    N1 = bytes.fromhex("9a54c9242ba7c7b5f3b9433c6e05431561316e3a6fe4b0fbe1f9f1a377b2065e")
    N2 = bytes.fromhex("3fe83078337d9e773bdd5df560a1bdae82736eefb223ad39b15b440750ba3970")
    context = addid + N1 + N2
    mak_label = b"pairwise key expansion for unicast and additional keys and nonce"
    print(f"计算MAK用到的Key:{BK.hex()}")
    print(f"计算MAK用到的内容:{context.hex() + mak_label.hex()}")
    key_material = Algo.kd_hmac_sha256(BK, context, mak_label, 96)
    assert len(key_material) == 96, f"预期96字节，实际得到{len(key_material)}字节"
    UEK = key_material[0:16]     # 单播加密密钥
    UCK = key_material[16:32]    # 单播完整性校验密钥
    MAK = key_material[32:48]    # 消息鉴别密钥 
    KEK = key_material[48:64]    # 密钥加密密钥
    NAE = key_material[64:96]    # 证书鉴别种子
    MIC_Key = MAK
    print(f"计算MIC用到的Key:{MIC_Key.hex()}")
    """消息完整性校验"""
    data = all_wai_data[:-20]
    mic_data = all_wai_data[-20:]
    MIC_Key = MAK
    print(f"KEK:{KEK.hex()}")
    print(f"完整性鉴别钥:{MIC_Key.hex()}")
    print(f"计算MIC用到的内容:{data.hex()}")
    mic = Algo.hmac_sha256(MIC_Key,data,20)
    print(f"计算结果MIC: {mic.hex()}, length: {len(mic)}")
    if mic.hex() == mic_data.hex():
        print("消息完整")
    else:
        print("消息不完整")