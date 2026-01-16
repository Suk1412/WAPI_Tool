from gmssl import sm2,func
import binascii
import os



from gmssl import sm2

def normalize_uncompressed_pub(pub_hex: str) -> str:
    """
    输入支持：
      - "04"||X||Y（130 hex，未压缩）
      - X||Y（128 hex）
    输出统一为 X||Y（128 hex，小写）
    """
    s = pub_hex.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if s.startswith("04") and len(s) == 130:
        s = s[2:]
    if len(s) != 128:
        raise ValueError("AE公钥需为未压缩点：04||X||Y 或 X||Y（X/Y各32字节）")
    return s

def sm2_shared_point(asue_priv_hex: str, ae_pub_hex: str) -> str:
    # 1) 解析私钥
    d = int(asue_priv_hex.strip().lower().removeprefix("0x"), 16)

    # 2) 取曲线阶 n，确保 1 <= d <= n-1
    n = int(sm2.default_ecc_table["n"], 16)
    d = d % n
    if d == 0:
        raise ValueError("ASUE私钥标量 d 不能为 0（mod n）")

    # 3) 规范化公钥点格式为 X||Y
    P = normalize_uncompressed_pub(ae_pub_hex)

    # 4) 构造对象（public_key 这里给个不以 04 开头的 dummy，避免触发 lstrip('04') 的坑）
    crypt = sm2.CryptSM2(private_key="0" * 64, public_key="0" * 128)

    # 5) 共享点：Z = d * P，返回 X||Y（128 hex）
    Z_xy = crypt._kg(d, P)
    return Z_xy

if __name__ == "__main__":


    dA = "f27b67a768bd43f9566edd42642d44c99ce1f9fbbb302a62e4b7ca544dddc031"
    PA = "c1c8e9182fa6e99e187be5b27f4955ce626ef01180a54e2e2e5503cd5e98400776d826ec231e27603568c56e4c305e15a4eba554690229f9d485387d0e44296a"

    dB = "6add22e0928b0ee3fe862fc65e0120db49d74905ec4f87b1a562dfb2b17b25df"
    PB = "62046ddb593d576535e7f767ed922f4528f921ed0f84b60054f9454fe10ce7d36c47de0b7c3dedf7440ebe46bbfdfc6f0421aecf58a7d4643c0eeef085d69eb4"


    Z = sm2_shared_point(dA, PB)
    Zx, Zy = Z[:64], Z[64:]
    print("Shared Point (X||Y) =", Z)
    print("X =", Zx)
    print("Y =", Zy)


    Z = sm2_shared_point(dB, PA)
    Zx, Zy = Z[:64], Z[64:]
    print("Shared Point (X||Y) =", Z)
    print("X =", Zx)
    print("Y =", Zy)