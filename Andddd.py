import base64
import os
import re
import sys


wapi_type = "SM2"


def ReadCertificates(fname):
    try:
        cert_path_list = __file__.split('/')[:-1]
        cert_path_list += ['clientcerts']
        cert_path = "/".join(cert_path_list)
        path = os.path.join(cert_path,fname)
        with open(path, "rb") as f:
            data = f.read()
            start = data.find(begin)
            if start == -1:
                raise ValueError("BEGIN not found")
            stop = data.find(end, start)
            if stop == -1:
                raise ValueError("END not found")
            stop += len(end)
            private_key_pem = data[start:stop] + b'\n'
        if sys.version_info[0] >= 3:
            text_cert = str(private_key_pem, "utf-8")
        cert_bytes = base64.b64decode(''.join(text_cert.splitlines()[1:-1]))
    except FileNotFoundError:
        return "None"   
    return cert_bytes

def pem_to_der(pem: bytes) -> bytes:
    b64 = re.sub(
        b"-----BEGIN [^-]+-----|-----END [^-]+-----|\\s",
        b"",
        pem
    )
    return base64.b64decode(b64)

def read_len(data, i):
    l = data[i]
    if l < 0x80:
        return l, i + 1
    n = l & 0x7f
    return int.from_bytes(data[i+1:i+1+n], 'big'), i + 1 + n


def read_tlv(data, i):
    tag = data[i]
    length, j = read_len(data, i + 1)
    value = data[j:j+length]
    return tag, length, value, j + length

def extract_ec_private_key(der: bytes) -> bytes:
    i = 0
    # PrivateKeyInfo ::= SEQUENCE
    tag, _, seq, _ = read_tlv(der, i)
    if tag != 0x30:
        raise ValueError("Not SEQUENCE")
    i = 0
    # version
    _, _, _, i = read_tlv(seq, i)
    # algorithmIdentifier
    _, _, _, i = read_tlv(seq, i)
    # privateKey OCTET STRING
    tag, _, priv, _ = read_tlv(seq, i)
    if tag != 0x04:
        raise ValueError("Expected OCTET STRING")
    return priv


    # i = 0
    # tag, _, seq, _ = read_tlv(priv, i)
    # if tag != 0x30:
    #     raise ValueError("Not ECPrivateKey")
    # i = 0
    # # version
    # _, _, _, i = read_tlv(seq, i)
    # # privateKey OCTET STRING
    # tag, _, d, _ = read_tlv(seq, i)
    # if tag != 0x04:
    #     raise ValueError("Expected privateKey OCTET STRING")
    # return d

def extract_d_from_ec_private_key(ec_der: bytes) -> bytes:
    i = 0
    tag, _, seq, _ = read_tlv(ec_der, i)
    if tag != 0x30:
        raise ValueError("Not ECPrivateKey")
    i = 0
    # version
    _, _, _, i = read_tlv(seq, i)
    # privateKey OCTET STRING
    tag, _, d, _ = read_tlv(seq, i)
    if tag != 0x04:
        raise ValueError("Expected privateKey OCTET STRING")
    return d

def extract_private_key(der: bytes) -> bytes:
    i = 0
    # PrivateKeyInfo ::= SEQUENCE
    tag, _, seq, _ = read_tlv(der, i)
    if tag != 0x30:
        raise ValueError("Not SEQUENCE")
    i = 0
    # version
    _, _, _, i = read_tlv(seq, i)
    # privateKey OCTET STRING
    tag, _, priv, i = read_tlv(seq, i)
    if tag != 0x04:
        raise ValueError("Expected OCTET STRING")
    return priv

def Get_Private_Key(algo:str, path: str) -> bytes:
    der = ReadCertificates(path)

    if algo == "SM2":
        begin = b'-----BEGIN PRIVATE KEY-----'
        end = b'-----END PRIVATE KEY----'
    elif algo == "ECC192":
        begin = b'-----BEGIN EC PRIVATE KEY-----'
        end = b'-----END EC PRIVATE KEY----'
    
    if algo=="SM2":
        inner = extract_ec_private_key(der)
        d = extract_d_from_ec_private_key(inner)
    elif algo=="ECC192":
        d = extract_private_key(der)
    else:
        print("未选择算法")
    return d.hex()


# private_key = Get_Private_Key('SM2','/home/wx/Documents/sta_cer/WAPI_Tool/clientcerts/sm2keypair.key')
private_key = Get_Private_Key("ECC192",'/home/wx/Documents/sta_cer/WAPI_Tool/clientcerts/wapi_asue.key')
print(private_key,int(len(private_key)/2))


