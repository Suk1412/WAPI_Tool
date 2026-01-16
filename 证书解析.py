
import base64
import os
import sys
from tlslite import X509

cert = "STA_01_only.cer"
key = "STA_01_only.key"

def ParseWAPICertificates(fname):
    path = os.path.join(fname)
    with open(path, "rb") as f:
        text_cert = f.read()
    if sys.version_info[0] >= 3:
        text_cert = str(text_cert, "utf-8")
        print("证书内容已转换为 UTF-8 字符串")
    cert_bytes = base64.b64decode(''.join(text_cert.splitlines()[1:-1]))
    return cert_bytes


def ParseWAPIKey(fname):
    path = os.path.join(fname)
    with open(path, "rb") as f:
        text_cert = f.read()
    if sys.version_info[0] >= 3:
        text_cert = str(text_cert, "utf-8")
        print("证书内容已转换为 UTF-8 字符串")
    cert_bytes = base64.b64decode(''.join(text_cert.splitlines()[1:-1]))
    return cert_bytes


A = ParseWAPICertificates(key)
print(A.hex())






