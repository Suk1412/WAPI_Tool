import hashlib
import hmac


def BytetoStr_Hex(data: bytes) -> str:
    """ 
        将16进制字节流转化为16进制字符串
    """
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return "".join([hex(i)[2:].zfill(2) for i in data])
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

def hmac_sha256(text: bytes, key: bytes, digest_length: int = 32) -> bytes:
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


def hmac_sha256_custom(text: bytes, key: bytes, digest_length: int = 32) -> bytes:
    """
    根据提供的C语言代码实现的HMAC-SHA256
    Args:
        text: 输入文本
        key: 密钥
        digest_length: 输出长度
    Returns:
        HMAC-SHA256结果
    """
    SHA256_BLOCK_SIZE = 64
    SHA256_DIGEST_SIZE = 32
    
    if digest_length > SHA256_DIGEST_SIZE:
        return b''
    
    # 初始化real_key为64字节全0
    real_key = bytearray([0] * SHA256_BLOCK_SIZE)
    
    # 处理密钥
    if len(key) > SHA256_BLOCK_SIZE:
        # 密钥过长，先哈希
        key_hash = hashlib.sha256(key).digest()
        real_key[:SHA256_DIGEST_SIZE] = key_hash
    else:
        # 密钥较短，直接复制（这里不做任何填充，只复制实际长度）
        real_key[:len(key)] = key
    
    # 创建ipad和opad
    ipad = bytearray([0x36] * SHA256_BLOCK_SIZE)
    opad = bytearray([0x5c] * SHA256_BLOCK_SIZE)
    
    # XOR操作（只操作实际密钥长度的部分）
    for i in range(len(key)):
        ipad[i] ^= real_key[i]
        print(ipad)
        opad[i] ^= real_key[i]

    # 第一次哈希：ipad + text
    hash1 = hashlib.sha256()
    print(ipad, text)
    hash1.update(ipad)
    hash1.update(text)
    temp_digest1 = hash1.digest()
    
    # 第二次哈希：opad + temp_digest1
    hash2 = hashlib.sha256()
    hash2.update(opad)
    hash2.update(temp_digest1)
    temp_digest2 = hash2.digest()
    return temp_digest2[:digest_length]

# 示例用法
if __name__ == "__main__":
    test_result = 3
    if test_result == 0:
        test_key  = StrtoByte_Hex("a16c4b52517c9b706dd3ea8c65b3ef09")
        test_text= StrtoByte_Hex("dc4ef4079191b07fb9402ae5")
    if test_result == 1:
        # 测试向量1
        test_key  = StrtoByte_Hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
        test_text = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" +\
                    b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"     
    elif test_result == 2:
        # 测试向量2
        test_key  = StrtoByte_Hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425")
        test_text= StrtoByte_Hex("cd"*50)
    elif test_result == 3:
        # 测试向量3
        test_key  = StrtoByte_Hex("0b"*32)
        test_text= b"Hi There"
    elif test_result == 4:
        # 测试向量4
        test_key  = StrtoByte_Hex("4a656665")
        test_text= b"what do ya want for nothing?"
    # 计算HMAC-SHA256
    result = hmac_sha256(test_text, test_key)
    # 打印结果（十六进制格式）
    print("HMAC-SHA256 Result:", result.hex())
    print(hmac_sha256_custom(test_text, test_key,32).hex())