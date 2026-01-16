import base64
import os
import re
import sys

class PrivateKeyParser():
    def __init__(self, algo):
        self.algo = algo
        self.begin = b'-----BEGIN EC PRIVATE KEY-----'
        self.end = b'-----END EC PRIVATE KEY-----'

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
    
    def merge_tlv(self,t,l,v):
        data = bytes([t,l]) + v 
        return data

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
        if self.algo == "SM2":
            self.begin = b'-----BEGIN PRIVATE KEY-----'
            self.end = b'-----END PRIVATE KEY----'
        elif self.algo == "ECC192":
            self.begin = b'-----BEGIN EC PRIVATE KEY-----'
            self.end = b'-----END EC PRIVATE KEY-----'

        der = self.ReadCertificates(path)
        if self.algo=="SM2":
            private_key = self.extract_ec_private_key(der)
        elif self.algo=="ECC192":
            private_key = self.extract_private_key(der)
        else:
            print("未选择算法")
        return private_key.hex()
    
    def Get_Identity(self, path: str) -> bytes:
        self.begin = b'-----BEGIN CERTIFICATE-----'
        self.end = b'-----END CERTIFICATE-----'
        der = self.ReadCertificates(path)
        print(der.hex())
        if self.algo=="SM2":
            Identity = self.extract_sm2_identity(der)
        elif self.algo=="ECC192":
            Identity = self.extract_ecc192_identity(der)
        return Identity.hex()
    
    def extract_commonName(self, der:bytes) -> bytes:
        ii = 0
        while ii < len(der):
            t, l, seq, ii = self.read_tlv(der, ii)
            t, l, v, _ = self.read_tlv(seq, 0)
            if v[:5].hex() == "0603550403":
                commonName = v[7:]
                return b"\x00" + bytes([l-7]) + commonName
        return commonName

    def extract_sm2_identity(self,der: bytes) -> bytes:
        i = 0
        tag, _, seq, _ = self.read_tlv(der, i)
        if tag != 0x30:
            raise ValueError("Not SEQUENCE")
        i = 0
        # 待签名部分 TBS Certificate
        _, _, seq, i = self.read_tlv(seq, i)
        i = 0
        # 版本 Version
        t, l, v, i = self.read_tlv(seq, i)
        # 证书序列号 Serial Number
        t, l, v, i = self.read_tlv(seq, i)
        Serial_Num = b"\x00" + bytes([l]) + v
        # 签名算法 Signature Algorithm
        t, l, v, i = self.read_tlv(seq, i)
        # # 签发者 Issuer
        t, l, v, i = self.read_tlv(seq, i)
        Issuer_CN = self.extract_commonName(v)
        # 有效期 Validity 
        t, l, v, i = self.read_tlv(seq, i)
        # 主体 Subject
        t, l, v, i = self.read_tlv(seq, i)
        Subject_CN = self.extract_commonName(v)
        # Subject = self.merge_tlv(t, l, v)
        return  Subject_CN + Issuer_CN + Serial_Num
    
    def extract_ecc192_identity(self,der: bytes) -> bytes:
        i = 0
        tag, _, seq, _ = self.read_tlv(der, i)
        if tag != 0x30:
            raise ValueError("Not SEQUENCE")
        i = 0
        # 待签名部分 TBS Certificate
        _, _, seq, i = self.read_tlv(seq, i)
        i = 0
        # 版本 Version
        t, l, v, i = self.read_tlv(seq, i)
        # 证书序列号 Serial Number
        t, l, v, i = self.read_tlv(seq, i)
        Serial_Num = self.merge_tlv(t, l, v)
        # 签名算法 Signature Algorithm
        t, l, v, i = self.read_tlv(seq, i)
        # 签发者 Issuer
        t, l, v, i = self.read_tlv(seq, i)
        Issuer = self.merge_tlv(t, l, v)
        # 有效期 Validity 
        t, l, v, i = self.read_tlv(seq, i)
        # 主体 Subject
        t, l, v, i = self.read_tlv(seq, i)
        Subject = self.merge_tlv(t, l, v)
        return Subject + Issuer + Serial_Num



if __name__ == '__main__':
    # private_key = PrivateKeyParser("ECC192").Get_Private_Key("wapi_asue.key")
    # print(private_key,int(len(private_key)/2))

    # private_key = PrivateKeyParser("SM2").Get_Private_Key("wapi_ae_sm2.key")
    # print(private_key,int(len(private_key)/2))

    # Identity = PrivateKeyParser("ECC192").Get_Identity("wapi_asue.cer")
    # print(Identity,int(len(Identity)/2))

    identity = PrivateKeyParser("SM2").Get_Identity("sm2cert.pem")
    print(identity,int(len(identity)/2))
    # ...



    # wait_Identity = "305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355020900ddb2e6c7b10540ca"
    # if Identity == wait_Identity:
    #     print("same")
    # else:
    #     print("no same")