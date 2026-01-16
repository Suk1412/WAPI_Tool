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
    
    # 测试向量1
    key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    content = b"pairwise key expansion for infrastructure unicast"

    # 测试向量2
    key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
    content = b"pairwise key expansion for infrastructure unicast"

    # 测试向量3
    key = "0102030405060708090a0b0c0d0e0f10"
    content = b"pairwise key expansion for infrastructure unicast"

    # 测试向量4
    key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    content = b"group key expansion for multicast and broadcast"

    # 测试向量5
    key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
    content = b"group key expansion for multicast and broadcast"

    # 测试向量6
    key = "0102030405060708090a0b0c0d0e0f10"
    content = b"group key expansion for multicast and broadcast"

    # 测试向量7
    key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    content = b"pre-share key expansion for adhoc network"

    # 测试向量8
    key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
    content = b"pre-share key expansion for adhoc network"

    # 测试向量9
    key = "0102030405060708090a0b0c0d0e0f10"
    content = b"pre-share key expansion for adhoc network"

    # key = "37e5fd47d6b41b45e5b07387d7f579ca98334cf3ef115683"
    # content = b"\xdc\x4e\xf4\x07\x91\x91\xb0\x7f\xb9\x40\x2a\xe5"



    # key  = "a16c4b52517c9b706dd3ea8c65b3ef09"
    # content= StrtoByte_Hex("dc4ef4079191b07fb9402ae5")

    output_length = 48
    result = kd_hmac_sha(content, StrtoByte_Hex(key), output_length,len(key))
    print(result.hex())


    output_length = 48
    result = kd_hmac_sha2(content, StrtoByte_Hex(key), output_length,len(key))
    print(result.hex())