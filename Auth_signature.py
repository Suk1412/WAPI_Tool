import binascii
import hashlib
import re
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from cryptography.hazmat.primitives.serialization import PrivateFormat, PublicFormat
from cryptography.hazmat.primitives.serialization import NoEncryption
from cryptography.hazmat.primitives.asymmetric import utils as ec_utils
from cryptography.hazmat.primitives.asymmetric import ec as ec_module
from cryptography.hazmat.backends.openssl.ec import _EllipticCurvePrivateKey



default_ecc_table = {
    'p': 'BDB6F4FE3E8B1D9E0DA8C0D46F4C318CEFE4AFE3B6B8551F',
    'a': 'BB8E5E8FBC115E139FE6A814FE48AAA6F0ADA1AA5DF91985',
    'b': '1854BEBDC31B21B7AEFC80AB0ECD10D5B1B3308E6DBF11C1',
    'Gx': '4AD5F7048DE709AD51236DE65E4D4B482C836DC6E4106640',
    'Gy': '02BB3A02D4AAADACAE24817A4CA3A1B014B5270432DB27D2',
    'n': 'BDB6F4FE3E8B1D9E0DA8C0D40FC962195DFAE76F56564677',
    'h': 1
}
def StrtoByte_Hex(data: str) -> bytes:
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

auth_identifier = "9a0b07fb7061b9c128046b74e5a2dd5e6530e3a9200caea8994c861ce881c182"
asue_challenge = "759f3b95ae42360a24219a06f0c0bdb6432e9ab7359316a6344f389502f76ed3"
sta_certificate ="30820220308201d4a00302010202010a300c06082a811cd7630101010500305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355301e170d3235313031313033323031325a170d3335313030393033323031325a305631143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310c300a060355040b0c033636363114301206035504030c0b5354415f30314041535545304a301406072a8648ce3d020106092a811cd76301010201033200045eed26359df60d17dc0c84609fd46e2b2676b76ace3ced1c9d1177e9dc0210bdfdb173a9a06b999368aba731ce38e2a5a381a53081a2301d0603551d0e041604144b9937f197d289b687352b8a3e328f9ae1a25db83081800603551d23047930778014f639eccba283ba6addecf6dad309199299a95e6aa154a452305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355820900ddb2e6c7b10540ca300c06082a811cd7630101010500033800303502190086761fd1d44f3b5f8d000dc0fc6eac92718f08fdf8ba102902184abaece391b9100b3e8a2dd5a00feba8f03fac19b64e455e"
private_key = "5caf475d34353431fef96f3e5d4310faea2df38c47ea87a9"
private_key_pem ="""-----BEGIN EC PRIVATE KEY-----
MGACAQEEGFyvR100NTQx/vlvPl1DEPrqLfOMR+qHqaALBgkqgRzXYwEBAgGhNAMy
AARe7SY1nfYNF9wMhGCf1G4rJna3as487RydEXfp3AIQvf2xc6mga5mTaKunMc44
4qU=
-----END EC PRIVATE KEY-----"""


tbs_bytes = auth_identifier + asue_challenge + sta_certificate

def sha256_hash(data: bytes) -> bytes:
    """
    计算数据的SHA-256哈希值
    
    Args:
        data: 待哈希的数据（bytes）
        
    Returns:
        哈希结果（32字节bytes）
    """
    if not isinstance(data, bytes):
        data = StrtoByte_Hex(data)
    hash_obj = hashlib.sha256()
    hash_obj.update(data)
    return hash_obj.digest()

def sha256_hash_hex(data: bytes) -> str:
    """
    计算数据的SHA-256哈希值，并返回十六进制字符串
    
    Args:
        data: 待哈希的数据（bytes）
        
    Returns:
        哈希结果的十六进制字符串（64个字符）
    """
    hash_data = sha256_hash(data).hex()
    print("SHA-256:", hash_data)
    return hash_data


class WAPIECC192Curve:
    """WAPI-ECC-192椭圆曲线参数定义"""
    def __init__(self):
        self.p = default_ecc_table["p"]
        self.a = default_ecc_table["a"]
        self.b = default_ecc_table["b"]
        self.xG = default_ecc_table["Gx"]
        self.yG = default_ecc_table["Gy"]
        self.n = default_ecc_table["n"]
        self.h = default_ecc_table["h"]
    
    def create_curve(self):
        """创建WAPI-ECC-192椭圆曲线"""
        # 使用cryptography库创建自定义椭圆曲线
        field = ec_module.FiniteField(self.p, ec_module.IntegerModRing(self.p))
        curve = ec_module.EllipticCurve(field, self.a, self.b)
        
        # 创建生成元点
        generator_point = ec_module.EllipticCurvePublicNumbers(
            self.xG, self.yG, curve
        ).public_key(default_backend())
        
        # 创建椭圆曲线参数
        return ec_module.EllipticCurveParameters(
            curve=curve,
            generator=generator_point,
            order=self.n,
            cofactor=self.h
        )



def ecdsa_sign(private_key: str, data: bytes) -> tuple[bytes, bytes]:
    """
    使用ECDSA算法对数据进行签名
    Args:
        private_key_pem: PEM格式的私钥
        data: 待签名的数据
        
    Returns:
        (r, s): 签名的r和s值，各24字节
    """
    try:
        # 计算SHA-256哈希
        print(f"待签名数据: {data[:64]}...")
        print(f"待签名数据长度: {len(data)} 字节")
        

        private_key = load_pem_private_key(
            private_key_pem.encode('utf-8'),
            password=None,
            backend=default_backend()
        )

        hash_value = sha256_hash_hex(data)
        
        # 进行ECDSA签名
        signature = private_key.sign(
            hash_value,
            ec_module.ECDSA(hashes.SHA256())
        )
        
        # 解析签名，获取r和s值
        r, s = decode_dss_signature(signature)
        print(f"签名r值（整数）: {r}")
        print(f"签名s值（整数）: {s}")
        
        # 将r和s转换为24字节的大端字节序
        # 如果数值小于24字节，前面补0
        r_bytes = r.to_bytes(24, byteorder='big')
        s_bytes = s.to_bytes(24, byteorder='big')
        
        print(f"r值（24字节）: {r_bytes.hex()}")
        print(f"s值（24字节）: {s_bytes.hex()}")
        
        return r_bytes, s_bytes
        
    except Exception as e:
        raise Exception(f"ECDSA签名失败: {str(e)}")

# ecdsa_sign(private_key, tbs_bytes)


def generate_wapi_key_pair():
    """
    生成WAPI-ECC-192密钥对
    
    Returns:
        (private_key_pem, public_key_pem): PEM格式的私钥和公钥
    """
    private_value = 0x5caf475d34353431fef96f3e5d4310faea2df38c47ea87a9

    placeholder_curve = ec.SECP256R1()
    public_numbers = ec.EllipticCurvePublicNumbers(
            x=1,  # 占位值
            y=1,  # 占位值
            curve=placeholder_curve
        )
    private_numbers = ec.EllipticCurvePrivateNumbers(
            private_value=private_value,
            public_numbers=public_numbers
        )
    private_key2 = private_numbers.private_key(default_backend())
    print(private_key2)

generate_wapi_key_pair()