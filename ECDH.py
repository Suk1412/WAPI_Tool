from math import ceil

# 曲线点类
class Point:
    def __init__(self, x, y):
        self.x = x
        self.y = y
    
    def is_infinite(self):
        return self.x is None and self.y is None
    
    def __eq__(self, other):
        if isinstance(other, Point):
            return self.x == other.x and self.y == other.y
        return False
    
    def __repr__(self):
        if self.is_infinite():
            return "INF"
        return f"Point(0x{self.x:x}, 0x{self.y:x})"

INF = Point(None, None)

class CryptoNegotiation(object):    
    def __init__(self):
        self.p = int(default_ecc_table['p'], 16)
        self.a = int(default_ecc_table['a'], 16)
        self.b = int(default_ecc_table['b'], 16)
        self.gx = int(default_ecc_table['gx'], 16)
        self.gy = int(default_ecc_table['gy'], 16)
        self.n = int(default_ecc_table['n'], 16)
        self.G = Point(self.gx, self.gy)  # 修正：创建Point对象
        self.coord_len = ceil(self.p.bit_length() / 8)

    def is_on_curve(self, P):
        """检查点是否在椭圆曲线上"""
        if P is None or P.is_infinite():
            return True
        # 计算 y² - (x³ + ax + b) mod p
        lhs = (P.y * P.y) % self.p
        rhs = (pow(P.x, 3, self.p) + self.a * P.x + self.b) % self.p
        return (lhs - rhs) % self.p == 0

    def inv_mod(self, x, m):
        """计算模逆"""
        if x == 0:
            raise ValueError("Cannot compute inverse of 0")
        return pow(x, m-2, m)

    def point_add(self, P, Q):
        """椭圆曲线点加法"""
        if P.is_infinite():
            return Q
        if Q.is_infinite():
            return P
        
        # 检查是否为负点
        if P.x == Q.x and (P.y + Q.y) % self.p == 0:
            return INF
        
        # 计算斜率
        if P != Q:
            # 点加法
            dx = (Q.x - P.x) % self.p
            dy = (Q.y - P.y) % self.p
            lam = (dy * self.inv_mod(dx, self.p)) % self.p
        else:
            # 点倍乘
            lam = ((3 * pow(P.x, 2, self.p) + self.a) * 
                   self.inv_mod((2 * P.y) % self.p, self.p)) % self.p
        
        # 计算结果点
        Rx = (pow(lam, 2, self.p) - P.x - Q.x) % self.p
        Ry = (lam * (P.x - Rx) - P.y) % self.p
        
        # 确保结果在曲线上
        result = Point(Rx, Ry)
        assert self.is_on_curve(result), "Point addition result not on curve"
        return result

    def scalar_mult(self, k, P):
        """标量乘法：k * P"""
        if not isinstance(P, Point):
            raise TypeError("P must be a Point object")
        if not self.is_on_curve(P):
            raise ValueError("Point P is not on the curve")
        
        R = INF
        current = P
        while k > 0:
            if k & 1:
                R = self.point_add(R, current)
            current = self.point_add(current, current)
            k >>= 1
        return R

    def parse_uncompressed_pubkey(self, pubkey_hex):
        """解析未压缩公钥（WAPI格式）"""
        # WAPI公钥通常以04开头（未压缩格式）
        if not pubkey_hex.startswith('04'):
            raise ValueError("Expected uncompressed public key starting with 04")
        
        # 移除前缀
        pubkey_data = pubkey_hex[2:]
        
        # 分割x和y坐标
        coord_len = len(pubkey_data) // 2
        x_hex = pubkey_data[:coord_len]
        y_hex = pubkey_data[coord_len:]
        
        # 转换为整数
        x = int(x_hex, 16)
        y = int(y_hex, 16)
        
        # 创建点对象并验证
        point = Point(x, y)
        if not self.is_on_curve(point):
            raise ValueError("Public key point is not on the curve")
        
        return point

    def generate_shared_secret(self, private_key_hex, peer_pubkey_hex):
        """
        生成ECDH共享密钥
        
        Args:
            private_key_hex: 本地私钥（16进制字符串）
            peer_pubkey_hex: 对方公钥（16进制字符串，通常以04开头）
        
        Returns:
            共享密钥（bytes）
        """
        try:
            # 解析私钥
            private_key = int(private_key_hex, 16)
            
            # 验证私钥范围
            if private_key <= 0 or private_key >= self.n:
                raise ValueError(f"Private key must be between 1 and {self.n-1}")
            
            # 解析公钥
            peer_point = self.parse_uncompressed_pubkey(peer_pubkey_hex)
            
            # 计算共享点: private_key * peer_point
            shared_point = self.scalar_mult(private_key, peer_point)
            
            if shared_point.is_infinite():
                raise ValueError("Shared point is infinite (invalid key pair)")
            
            # WAPI通常使用x坐标作为共享密钥
            shared_secret = shared_point.x.to_bytes(self.coord_len, byteorder='big')
            
            return shared_secret
            
        except Exception as e:
            raise ValueError(f"ECDH key agreement failed: {str(e)}") from e

# WAPI ECC参数表
default_ecc_table = {
    'p': 'BDB6F4FE3E8B1D9E0DA8C0D46F4C318CEFE4AFE3B6B8551F',
    'a': 'BB8E5E8FBC115E139FE6A814FE48AAA6F0ADA1AA5DF91985',
    'b': '1854BEBDC31B21B7AEFC80AB0ECD10D5B1B3308E6DBF11C1',
    'gx': '4AD5F7048DE709AD51236DE65E4D4B482C836DC6E4106640',
    'gy': '02BB3A02D4AAADACAE24817A4CA3A1B014B5270432DB27D2',
    'n': 'BDB6F4FE3E8B1D9E0DA8C0D40FC962195DFAE76F56564677',
}

# 使用示例
if __name__ == "__main__":
    try:
        # 创建ECDH对象
        ecdh = CryptoNegotiation()
        # 模拟双方密钥对
        # 注意：实际使用中应该使用密码学安全的随机数生成私钥
        alice_private = "5caf475d34353431fef96f3e5d4310faea2df38c47ea87a9"
        # bob_private = "FEDCBA0987654321FEDCBA0987654321FEDCBA0987654321"
        
        # 生成公钥
        alice_public = ecdh.scalar_mult(int(alice_private, 16), ecdh.G)        
        # 转换为公钥字符串（04开头的未压缩格式）
        alice_pub_hex = f"04{alice_public.x:048x}{alice_public.y:048x}"
        bob_pub_hex = f"0438786f0d6cef597afe27e014a933e568d8757da34d18890456d57b6315cb9bc3f005c31f1a259f10ca1091d43c7571f7"
        
        print(f"Alice公钥: {alice_pub_hex}")
        print(f"Bob公钥: {bob_pub_hex}")
        
        # Alice计算共享密钥
        alice_shared = ecdh.generate_shared_secret(alice_private, bob_pub_hex)
        
        print(f"\nAlice共享密钥: 0x{alice_shared.hex()}")
        
      
    except Exception as e:
        print(f"错误: {e}")