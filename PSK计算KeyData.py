
from ecc_192 import CryptoNegotiation
from hmac_sha256 import StrtoByte_Hex

Algo = CryptoNegotiation()
password = b"password"
addid = "dc4ef4079190dc4ef40145cf"
N1 = "e8ea904741c0ec04e4f22cfc6f9237125c7f789d905aa82c1f09e8c6c9497613"
N2 = "a6b1e27a1804ddbb9453f2d8480a7d3a4906164bbf2ef8d652255d272dd2404b"


data = StrtoByte_Hex("000000dc4ef4079190dc4ef40145cf5c365c365c365c365c365c365c365c395c365c365c365c365c365c365c365c36102eaefa27630e9012687d304255f606e6000abe096c1f468762e6a915d1ab9d0f51b7acdb")
mic_data = data[:-20]
mac_data = data[-20:]

countent = b""
bk_label = b"preshared key expansion for authentication and key negotiation"
print(f"计算BK需要用到的Key:{password}")
print(f"计算BK用到的内容:{bk_label.hex()}")
BK = Algo.kd_hmac_sha256(password, countent, bk_label, 16)
print(f"BK结果:{BK.hex()},{len(BK)}")

context = StrtoByte_Hex(addid + N1 + N2)
mak_label = b"pairwise key expansion for unicast and additional keys and nonce"
print(f"计算MAK用到的Key:{BK.hex()}")
print(f"计算MAK用到的内容:{context.hex() + mak_label.hex()}")
key_material = Algo.kd_hmac_sha256(BK, context, mak_label, 96)
assert len(key_material) == 96, f"预期96字节，实际得到{len(key_material)}字节"

UEK = key_material[0:16]     # 单播加密密钥
UCK = key_material[16:32]    # 单播完整性校验密钥
MAK = key_material[32:48]    # 消息鉴别密钥 Algo
KEK = key_material[48:64]    # 密钥加密密钥
NAE = key_material[64:96]    # 证书鉴别种子
print(f"单播加密密钥 UEK: {UEK.hex()}")
print(f"单播完整性校验密钥 UCK: {UCK.hex()}")
print(f"消息鉴别密钥 MAK: {MAK.hex()}")
print(f"密钥加密密钥 KEK: {KEK.hex()}")
print(f"证书鉴别种子 NAE: {NAE.hex()}")

NMK = bytes.fromhex("c800bade39f7a9240d12a4b8a033b8a2")
key_announcement_id = bytes.fromhex("5c365c365c365c365c365c365c365c36")
from gmssl.sm4 import CryptSM4, SM4_ENCRYPT
sm4 = CryptSM4()
sm4.set_key(KEK, SM4_ENCRYPT)
encrypted_nmk = sm4.crypt_cbc(
    iv=key_announcement_id,
    input_data=NMK
)
print(f"key_announcement_id:{key_announcement_id.hex()}")
print(f"encrypted_nmk:{encrypted_nmk.hex()}")
print(encrypted_nmk.hex())


MIC_Key = MAK
print(f"计算MAC用到的Key:{MIC_Key.hex()}")
print(f"计算MAC用到的内容:{mic_data.hex()}")
mic = Algo.hmac_sha256(MIC_Key,mic_data,20)
print(f"计算结果MAC: {mic.hex()}, length: {len(mic)}")
mic_reselt = mic.hex()
print(mic_reselt)
if mic_reselt == mac_data.hex():
    print("校验正常")
else:
    print("校验失败")
