
import struct

from 证书解析 import ParseCertificates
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

cert_data = StrtoByte_Hex("30820220308201d4a00302010202010a300c06082a811cd7630101010500305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355301e170d3235313031313033323031325a170d3335313030393033323031325a305631143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310c300a060355040b0c033636363114301206035504030c0b5354415f30314041535545304a301406072a8648ce3d020106092a811cd76301010201033200045eed26359df60d17dc0c84609fd46e2b2676b76ace3ced1c9d1177e9dc0210bdfdb173a9a06b999368aba731ce38e2a5a381a53081a2301d0603551d0e041604144b9937f197d289b687352b8a3e328f9ae1a25db83081800603551d23047930778014f639eccba283ba6addecf6dad309199299a95e6aa154a452305031143012060a0992268993f22c640119160457415049310b300906035504061302434e310d300b060355040a0c0432363234310b3009060355040b0c025a58310f300d06035504030c065a5840415355820900ddb2e6c7b10540ca300c06082a811cd7630101010500033800303502190086761fd1d44f3b5f8d000dc0fc6eac92718f08fdf8ba102902184abaece391b9100b3e8a2dd5a00feba8f03fac19b64e455e")

cert_data = ParseCertificates("STA_01_only.cer")

def Get_Identity(cert_data):
    try:
        Cert_Type = cert_data[0:2]
        Cert_Length = struct.unpack(">H",cert_data[2:4])[0]
        Cert_Body = cert_data[4:4+Cert_Length]
        Cert_Length = struct.unpack(">H",cert_data[6:8])[0]
        Cert_Data = cert_data[8:8+Cert_Length]
        Signature_Data = cert_data[8+Cert_Length:]
        Body_List = []
        while Cert_Length > 0:
            if Cert_Data[0:2] != b"\xa3\x81":
                value_length = 2 + Cert_Data[1]
                value = Cert_Data[:value_length]
                Body_List.append(value)
                Cert_Length = Cert_Length - value_length
                Cert_Data = Cert_Data[value_length:]
            elif Cert_Data[0:2] == b"\xa3\x81":
                value_length = 3 + Cert_Data[2]
                value = Cert_Data[:value_length]
                Body_List.append(value)
                Cert_Length = Cert_Length - value_length
                Cert_Data = Cert_Data[value_length:]
        signatureAlgorithm_length = Signature_Data[1]
        signatureAlgorithm = Signature_Data[:2+signatureAlgorithm_length]
        signatureValue_length = Signature_Data[3+signatureAlgorithm_length]
        signatureValue = Signature_Data[2+signatureAlgorithm_length:]
    except IndexError:
        pass
    return Body_List


Body_List = Get_Identity(cert_data)
result = b"".join([Body_List[i] for i in (5, 3, 1)]).hex()
print(result)
