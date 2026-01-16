import hashlib
import hmac

def hmac_sha256(text: bytes, key: bytes, digest_length: int = 32) -> bytes:
    if digest_length > 32:
        raise ValueError("digest_length cannot exceed 32 for SHA256")
    h = hmac.new(key, text, hashlib.sha256)
    return h.digest()[:digest_length]

def kd_hmac_sha(text: bytes, key: bytes, length: int, key_len:int) -> bytes:
    if length <= 0:
        raise ValueError("length must be greater than 0")  
    SHA256_DIGEST_SIZE = 32
    output = bytearray()
    current_text = text
    key = key[:key_len]
    while length > 0:
        # 计算当前轮次的HMAC-SHA256
        digest_size = min(SHA256_DIGEST_SIZE, length)
        digest = hmac_sha256(current_text, key, digest_size)
        # 添加到输出结果
        output.extend(digest)
        # 更新下一轮的输入文本（使用当前轮的输出作为下一轮的输入）
        current_text = digest
        # 更新剩余需要生成的长度\x
        length -= digest_size
    return bytes(output)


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

# 示例用法
if __name__ == "__main__":
    n = 2
    if n == 1:
        # 计算BK值
        key = b"password"
        content = b"preshared key expansion for authentication and key negotiation"
        output_length = 16
        result = kd_hmac_sha(content, key, output_length, len(key))
        BK = result.hex()
        print(f"计算BK时用到的key:{key}")
        print(f"计算BK时用到的数据:{content}")
        print(f"BK结果:{BK}")
        print(f"result:{result[:16].hex()}")

        # 计算MAK值
        key = BK
        content = "dc4ef40791908cdf2c9f08d1" \
        "dc14a55e0e7371d1f0784f5b25eeda444f1581b521c64fb3f7600d0f5581c715" \
        "78224ce8166db237285a40fc97e284cd345593a8d712b7d74fd9c6dd509891d9"
        output_length = 96
        result = kd_hmac_sha(StrtoByte_Hex(content)+b"pairwise key expansion for unicast and additional keys and nonce", StrtoByte_Hex(key), output_length,len(key))
        MAK = result[32:48].hex()
        print(f"计算MAK时用到的key:{key}")
        print(f"计算MAK时用到的数据:{content}")
        print(f"MAK结果:{MAK}")

        # 计算MIC值
        content = "00" \
        "6c22e92544f5d35bfb11915d2ed077df" \
        "00" \
        "dc4ef40791908cdf2c9f08d1" \
        "78224ce8166db237285a40fc97e284cd345593a8d712b7d74fd9c6dd509891d9" \
        "dc14a55e0e7371d1f0784f5b25eeda444f1581b521c64fb3f7600d0f5581c715" \
        "441601000100001472020100001472010014720100000000"
        key = MAK
        result = hmac_sha256(StrtoByte_Hex(content), StrtoByte_Hex(key), 20)
        MIC = result.hex()
        print(f"计算MIC时用到的key:{key}")
        print(f"计算MIC时用到的数据:{content}")
        print(f"MIC结果:{MIC}")
    elif n==2:
        # 计算BK值
        key = b"password"
        content = b"preshared key expansion for authentication and key negotiation"
        output_length = 16
        result = kd_hmac_sha(content, key, output_length, len(key))
        BK = result.hex()
        print(f"计算BK时用到的key:{key}")
        print(f"计算BK时用到的数据:{content}")
        print(f"BK结果:{BK}")
        print(f"result:{result[:16].hex()}")

        # 计算MAK值
        key = BK
        content = "dc4ef4079190b07fb9402ae5" \
        "cbf69354f1579b864826a11eab3cf0cd108a2be77660d0a4b35f51f9cfc147d9" \
        "1b4e8346b60d0b071336c979645fa94cbb1870e7843f18e5581d25026f8465a4"
        output_length = 96
        result = kd_hmac_sha(StrtoByte_Hex(content)+b"pairwise key expansion for unicast and additional keys and nonce", StrtoByte_Hex(key), output_length,len(key))
        MAK = result[32:48].hex()
        print(f"计算MAK时用到的key:{key}")
        print(f"计算MAK时用到的数据:{content}")
        print(f"MAK结果:{MAK}")

        # 计算MIC值
        content = "00" \
        "ebb64fd207a3e2df306a6201abbffd68" \
        "00" \
        "dc4ef4079190b07fb9402ae5" \
        "1b4e8346b60d0b071336c979645fa94cbb1870e7843f18e5581d25026f8465a4" \
        "cbf69354f1579b864826a11eab3cf0cd108a2be77660d0a4b35f51f9cfc147d9" \
        "441601000100001472020100001472010014720100000000"
        key = MAK
        result = hmac_sha256(StrtoByte_Hex(content), StrtoByte_Hex(key), 20)
        MIC = result.hex()
        print(f"计算MIC时用到的key:{key}")
        print(f"计算MIC时用到的数据:{content}")
        print(f"MIC结果:{MIC}")

            
                