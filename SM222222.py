from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

def extract_ec_d(path: str) -> bytes:
    with open(path, 'rb') as f:
        data = f.read()

    key = serialization.load_pem_private_key(data, None)

    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("Not EC/SM2 key")

    d = key.private_numbers().private_value
    return d.to_bytes(32, 'big')


path = "/home/wx/Documents/sta_cer/WAPI_Tool/clientcerts/sm2keypair.pem"
print(extract_ec_d(path))