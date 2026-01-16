

from ecc_192 import CryptoNegotiation
from hmac_sha256 import StrtoByte_Hex


ecdh_asue_public = "04799d9f27c7c055c82e534aa207f989e113270673e360ab076cc57458312d75f54d662abd699b2d77ff50fa351421ee71"
t_ae_private_key = "bd1476f11c73ba1d643f0486acc5d3457ab2c72bc6c8dd68"
addid = "bca511bfc864dc4ef40145d0"
ECDH_N1 = "87c0b1492f541e6cc15bcff9ba25a89c4a7d81a7ff9a0fb7c54012fba65cfb24"
ECDH_N2 = "043714371da3eb13b87620d8b9991cdc9b74f2b2b2b3c4c08b68f72345fe959c"
print("=*"*25)
print(f"ecdh_asue_public:{ecdh_asue_public}")
print(f"ADDID:{addid}")
print(f"N1:{ECDH_N1}")
print(f"N2:{ECDH_N2}")
print("=*"*25)

Algo = CryptoNegotiation()
print(f"t_ae_private_key:{t_ae_private_key}")
Z = Algo.scalar_mult(int(t_ae_private_key,16), Algo.parse_uncompressed_pubkey(ecdh_asue_public))

shared_secret_x = Z.x.to_bytes(24, byteorder='big')
print(f"计算BK需要用到的Key:{shared_secret_x.hex()}")
salt = bytes.fromhex(ECDH_N1) + bytes.fromhex(ECDH_N2)
bk_label = b"base key expansion for key and additional nonce"
BK = Algo.kd_hmac_sha256(shared_secret_x, salt, bk_label, 16)
print(f"计算BK用到的内容:{salt.hex() + bk_label.hex()}")
print(f"BK结果:{BK.hex()},{len(BK)}")
context = bytes.fromhex(addid)
BKID = Algo.kd_hmac_sha256(BK, context, b"", 16)
print(f"BKID结果:{BKID.hex()},{len(BKID)}")
