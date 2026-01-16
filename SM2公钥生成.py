from gmssl import sm2,func
import binascii
import os

# 创建一个 SM2 对象（不需要预设私钥/公钥）
crypt_sm2 = sm2.CryptSM2(private_key='', public_key='')

# 正确生成临时 SM2 密钥对的方法

private_key = os.urandom(32).hex()          # 32 字节随机
private_key = "5a9859a7b6df5bca7af514c4db1aa0d35c4f33e11a075174a0dc4055d58d37e8"
sm2_crypt = sm2.CryptSM2(private_key='', public_key='')
print(sm2_crypt.ecc_table['g'])
public_key = sm2_crypt._kg(int(private_key, 16),sm2_crypt.ecc_table['g'])
print(f"private_key: {private_key}", int(len(private_key)/2))
print(f"public_key: {public_key}", int(len(public_key)/2))
