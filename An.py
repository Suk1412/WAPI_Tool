
import os
import re


def do_set_t_private_key():
    """ 更新临时私钥 """
    t_asue_private_key = os.urandom(24).hex()
    mac_pattern = re.compile('^[0-9a-fA-F]{48}$')
    if re.search(mac_pattern, t_asue_private_key, flags=0):
        print(f"临时私钥:{t_asue_private_key}") 
    elif t_asue_private_key is None:
        text = "更新临时私钥出错"
        raise ValueError(text)
    
do_set_t_private_key()