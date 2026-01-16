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
    opt = "校验"
    if opt == "测试":
        # 测试数据
        test_key = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\x20"
        test_key = StrtoByte_Hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425")
        test_key = StrtoByte_Hex("0102030405060708090a0b0c0d0e0f10")
        test_text = b"pairwise key expansion for infrastructure unicast"
        BK_Label = b"base key expansion for key and additional nonce"
        MAK_Label = b"pairwise key expansion for unicast and additional keys and nonce"
        ce_9 = b"pre-share key expansion for adhoc network"
        test_key = StrtoByte_Hex("0102030405060708090a0b0c0d0e0f10")
        test_text = ce_9    
        output_length = 48  # 生成64字节的输出
        # 执行密钥导出
        result = kd_hmac_sha(test_text, test_key, output_length,len((test_key)))
        # 打印结果
        print(f"Input Text: {test_text.hex()}")
        print(f"Key: {test_key.hex()}")
        print(f"Output Length: {output_length} bytes")
        print(f"Output Result: {result.hex()}")
        print(f"Actual Output Length: {len(result)} bytes")
        # 验证结果长度
        assert len(result) == output_length, f"Expected length {output_length}, got {len(result)}"
        print("Test passed!")

    if opt == "校验":
        # 计算BK值
        key = "7d7b009656717737c0f8aaa39b4342039dd501dba52ac53c"
        content = "7cd86e565867c4d7d56f44ee32884ad3ab7eb8b676bfe8ca0a1660adba20d8a3759f3b95ae42360a24219a06f0c0bdb6432e9ab7359316a6344f389502f76ed362617365206b657920657870616e73696f6e20666f72206b657920616e64206164646974696f6e616c206e6f6e6365"
        output_length = 16
        result = kd_hmac_sha(StrtoByte_Hex(content), StrtoByte_Hex(key), output_length,len(key))
        result2 = kd_hmac_sha(StrtoByte_Hex(content), StrtoByte_Hex(key), 48,len(key))
        BK = result.hex()
        print(f"计算BK时用到的key:{key}")
        print(f"计算BK时用到的数据:{content}")
        print(f"BK结果:{BK}")
        print(f"result2:{result2[:16].hex()}")

        # 计算MAK值
        key = BK
        content = "7cd86e565867c4d7d56f44ee32884ad3ab7eb8b676bfe8ca0a1660adba20d8a3759f3b95ae42360a24219a06f0c0bdb6432e9ab7359316a6344f389502f76ed362617365206b657920657870616e73696f6e20666f72206b657920616e64206164646974696f6e616c206e6f6e6365"
        output_length = 96
        result = kd_hmac_sha(StrtoByte_Hex(content), StrtoByte_Hex(key), output_length,len(key))
        MAK = result[32:48].hex()
        print(f"计算MAK时用到的key:{key}")
        print(f"计算MAK时用到的数据:{content}")
        print(f"MAK结果:{MAK}")

        # 计算MIC值
        content = "00d65bbf0fea9e7800672a3402dd52198200dc4ef4079191b07fb9402ae51b4e8346b60d0b071336c979645fa94cbb1870e7843f18e5581d25026f8465a47b73e07c7835acc76b06103aa67e5469301021800c20f80262472c3751b8b21b441601000100001472020100001472010014720100000000"
        key = MAK
        result = hmac_sha256(StrtoByte_Hex(content), StrtoByte_Hex(key), 20)
        MIC = result.hex()
        print(f"计算MIC时用到的key:{key}")
        print(f"计算MIC时用到的数据:{content}")
        print(f"MIC结果:{MIC}")

        