import base64
import os
import re
import sys

class PrivateKeyParser():
    def __init__(self, algo):
        self.algo = algo
        if self.algo == "SM2":
            self.begin = b'-----BEGIN PRIVATE KEY-----'
            self.end = b'-----END PRIVATE KEY----'
        elif self.algo == "ECC192":
            self.begin = b'-----BEGIN EC PRIVATE KEY-----'
            self.end = b'-----END EC PRIVATE KEY----'

    def ReadCertificates(self, fname):
        try:
            cert_path_list = __file__.split('/')[:-1]
            cert_path_list += ['clientcerts']
            cert_path = "/".join(cert_path_list)
            path = os.path.join(cert_path,fname)
            with open(path, "rb") as f:
                data = f.read()
                start = data.find(self.begin)
                if start == -1:
                    raise ValueError("BEGIN not found")
                stop = data.find(self.end, start)
                if stop == -1:
                    raise ValueError("END not found")
                stop += len(self.end)
                private_key_pem = data[start:stop] + b'\n'
            if sys.version_info[0] >= 3:
                text_cert = str(private_key_pem, "utf-8")
            cert_bytes = base64.b64decode(''.join(text_cert.splitlines()[1:-1]))
        except FileNotFoundError:
            return "None"   
        return cert_bytes

    def read_len(self,data, i):
        l = data[i]
        if l < 0x80:
            return l, i + 1
        n = l & 0x7f
        return int.from_bytes(data[i+1:i+1+n], 'big'), i + 1 + n

    def read_tlv(self, data, i):
        tag = data[i]
        length, j = self.read_len(data, i + 1)
        value = data[j:j+length]
        return tag, length, value, j + length

    def extract_ec_private_key(self,der: bytes) -> bytes:
        i = 0
        # PrivateKeyInfo ::= SEQUENCE
        tag, _, seq, _ = self.read_tlv(der, i)
        if tag != 0x30:
            raise ValueError("Not SEQUENCE")
        i = 0
        # version
        _, _, _, i = self.read_tlv(seq, i)
        # algorithmIdentifier
        _, _, _, i = self.read_tlv(seq, i)
        # privateKey OCTET STRING
        tag, _, priv, _ = self.read_tlv(seq, i)
        if tag != 0x04:
            raise ValueError("Expected OCTET STRING")
        i = 0
        tag, _, seq, _ = self.read_tlv(priv, i)
        if tag != 0x30:
            raise ValueError("Not ECPrivateKey")
        i = 0
        # version
        _, _, _, i = self.read_tlv(seq, i)
        # privateKey OCTET STRING
        tag, _, priv, _ = self.read_tlv(seq, i)
        if tag != 0x04:
            raise ValueError("Expected privateKey OCTET STRING")
        return priv


    def extract_private_key(self, der: bytes) -> bytes:
        i = 0
        # PrivateKeyInfo ::= SEQUENCE
        tag, _, seq, _ = self.read_tlv(der, i)
        if tag != 0x30:
            raise ValueError("Not SEQUENCE")
        i = 0
        # version
        _, _, _, i = self.read_tlv(seq, i)
        # privateKey OCTET STRING
        tag, _, priv, i = self.read_tlv(seq, i)
        if tag != 0x04:
            raise ValueError("Expected OCTET STRING")
        return priv

    def Get_Private_Key(self, path: str) -> bytes:
        der = self.ReadCertificates(path)
        if self.algo=="SM2":
            private_key = self.extract_ec_private_key(der)
        elif self.algo=="ECC192":
            private_key = self.extract_private_key(der)
        else:
            print("未选择算法")
        return private_key.hex()

if __name__ == '__main__':
    private_key = PrivateKeyParser("SM2").Get_Private_Key('/home/wx/Documents/sta_cer/WAPI_Tool/clientcerts/sm2keypair.pem')
    print(private_key,int(len(private_key)/2))
    private_key = PrivateKeyParser("ECC192").Get_Private_Key('/home/wx/Documents/sta_cer/WAPI_Tool/clientcerts/wapi_asue.key')
    print(private_key,int(len(private_key)/2))


