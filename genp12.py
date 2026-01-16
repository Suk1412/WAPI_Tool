import secrets


p  = 0xBDB6F4FE3E8B1D9E0DA8C0D46F4C318CEFE4AFE3B6B8551F
a  = 0xBB8E5E8FBC115E139FE6A814FE48AAA6F0ADA1AA5DF91985
b  = 0x1854BEBDC31B21B7AEFC80AB0ECD10D5B1B3308E6DBF11C1
Gx = 0x4AD5F7048DE709AD51236DE65E4D4B482C836DC6E4106640
Gy = 0x02BB3A02D4AAADACAE24817A4CA3A1B014B5270432DB27D2
n  = 0xBDB6F4FE3E8B1D9E0DA8C0D40FC962195DFAE76F56564677

class Point:
    __slots__ = ("x","y")
    def __init__(self, x, y):
        self.x = x
        self.y = y
    def is_infinite(self):
        return self.x is None and self.y is None
    def __repr__(self):
        if self.is_infinite():
            return "<INF>"
        return f"Point({hex(self.x)}, {hex(self.y)})"


Gx = 0x29057141a38de57a8ccbb9664e83344e1099120e5daca61e
Gy = 0x4088504f57de8bd72d26489c76aab2c7443d458cb63f060c

Gx = 0x68dc6a27170388a76bed4869001c872da711336bfabeac64
Gy = 0x438ee578c16f06016cf9aaaa3e109e216284837b60ee0fb6
     

P = Point(Gx, Gy)
def is_on_curve(P):
    if P is None or P.is_infinite():
        return True
    return (P.y * P.y - (P.x * P.x * P.x + a * P.x + b)) % p == 0
print(is_on_curve(P))


# 计算临时私钥
def generate_ephemeral_private(n_val):
    """生成 1..n-1 范围的临时私钥 x"""
    while True:
        x = secrets.randbelow(n_val)
        if 1 <= x < n_val:
            return x
        
x = generate_ephemeral_private(n)
print(f"private key:{hex(x)[2:]}")
