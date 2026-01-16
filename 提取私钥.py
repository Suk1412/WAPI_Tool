import base64
import os
import re
import sys
def ReadCertificates(fname):
    try:
        cert_path_list = __file__.split('/')[:-1]
        cert_path_list += ['clientcerts']
        cert_path = "/".join(cert_path_list)
        path = os.path.join(cert_path,fname)
        with open(path, "rb") as f:
            text_cert = f.read()
            print(text_cert)
        if sys.version_info[0] >= 3:
            text_cert = str(text_cert, "utf-8")
        cert_bytes = base64.b64decode(''.join(text_cert.splitlines()[1:-1]))
    except FileNotFoundError:
        return "None"   
    return cert_bytes

def Get_Private_Key(keyfile):
    cert_data = ReadCertificates(keyfile)
    try:
        if cert_data != "None":
            Cert_Type = int(cert_data[0])
            Cert_Length = int(cert_data[1])
            Cert_Body = cert_data[2:]
            Body_List = []
            while Cert_Length > 0:
                id = int(Cert_Body[0])
                length = int(Cert_Body[1])
                value = Cert_Body[2:2+length]
                Cert_Body = Cert_Body[2+length:]
                Cert_Length = Cert_Length - 2 - len(value)
                Body_List.append(value)
            private_key = Body_List[1].hex()
        else:
            private_key = None
    except IndexError:
        pass
    return private_key

if __name__ == '__main__':

    asue_private_key = Get_Private_Key("wapi_asue.key")
    if asue_private_key is not None:
        mac_pattern = re.compile('^[0-9a-fA-F]{48}$')
        if re.search(mac_pattern, asue_private_key, flags=0):
            print(asue_private_key)   
    else:
        print("222")