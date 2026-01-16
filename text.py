import os
BytesNumber = 8
shuiji_data = os.urandom(int(BytesNumber))
print(f"生成随机数-->{shuiji_data.hex()}")