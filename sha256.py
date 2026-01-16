import hashlib
data = bytes.fromhex("304380F9F2B8E71B2A966EE7D22A8F3F0B56B2C6")
h = hashlib.sha256(data).digest()
print(h)