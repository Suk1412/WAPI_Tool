
from ecc_192 import CryptoNegotiation
from hmac_sha256 import StrtoByte_Hex

Algo = CryptoNegotiation()
password = b"password"
addid = "dc4ef4079190103c596cd23a"
N1 = "7e840084295eef20c63cf758ed022895bcc16546af5766ddfe11a12a83c83927"
N2 = "ae091123baf2646932c1082649f553c30d415513dfc7315b7b3a9a8723c0d520"


# addid = "dc4ef4079190bca511bfc864"
# N1 = "75a2b1add87325dbba895d356dfd775c477cc7c43815beb12f167dc2c2034477"
# N2 = "1b4e8346b60d0b071336c979645fa94cbb1870e7843f18e5581d25026f8465a4"


# addid = "dc4ef40791908cdf2c9f08d1"
# N1 = "dc14a55e0e7371d1f0784f5b25eeda444f1581b521c64fb3f7600d0f5581c715"
# N2 = "78224ce8166db237285a40fc97e284cd345593a8d712b7d74fd9c6dd509891d9"

data = StrtoByte_Hex("000000dc4ef4079190103c596cd23a5c365c365c365c365c365c365c365c36a8de4d3c55cf1eb239b65293403e1949c0d88fa9")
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
