
from ecc_192 import CryptoNegotiation


addid = bytes.fromhex("bca511bfc864dc4ef40145cf")
password = b"password"

Algo = CryptoNegotiation()
bk_label = b"preshared key expansion for authentication and key negotiation"
print(f"计算BK需要用到的Key:{password}")
BK = Algo.kd_hmac_sha256(password, b"", bk_label, 16)
print(f"计算BK用到的内容:{bk_label.hex()}")
print(f"BK结果:{BK.hex()},{len(BK)}")
context = addid
BKID = Algo.kd_hmac_sha256(BK, context, b"", 16)
print(f"BKID结果:{BKID.hex()},{len(BKID)}")