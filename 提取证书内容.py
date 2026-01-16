


import base64
import os
import sys
begin = b"-----BEGIN CERTIFICATE-----"
end = b"-----END CERTIFICATE-----"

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
        print(cert_bytes.hex())
    except FileNotFoundError:
        return "None"   
    return cert_bytes


ReadCertificates("wapi_asue.cer")
# ReadCertificates("sm2cert.pem")
