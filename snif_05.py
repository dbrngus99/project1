from scapy.all import *
from binascii import hexlify
import struct
import sys
import datetime

def dev_hex(hexs):
    dst_hex = hexlify(hexs).decode()
    hex1 = ":".join(dst_hex[i:i+2] for i in range(0, len(dst_hex), 2))
    return hex1.upper()

def port_str(port_num):
    return struct.unpack('>H', port_num)[0]

def pro_name(etype_hex):
    if etype_hex == "0800":
        return "IPv4 (0x0800)"
    elif etype_hex == "0806":
        return "ARP (0x0806)"
    elif etype_hex == "8035":
        return "RARP (0x8035)"
    elif etype_hex == "86DD":
        return "IPv6 (0x86DD)"
    else:
        return f"else (0x{etype_hex})"

def l4_pro(pro):
    if pro ==6:
        return "TCP (6)"
    elif pro == 17:
        return "UDP (17)"
    elif pro ==1:
        return "ICMP (1)"
    else: 
        return f"else ({pro})"
def rrr(packet):
    time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    raw_packet = bytes(packet)
    dst_bytes = raw_packet[0:6]
    print("=" *60)
    print(f"{time}")
    print(f"DST_ADD : {dev_hex(dst_bytes)}")
    
    sor_bytes = raw_packet[6:12]
    print(f"SOR_ADD : {dev_hex(sor_bytes)}")
    
    etype = raw_packet[12:14]
    et_hex = hexlify(etype).decode().upper()
    print(pro_name(et_hex))
    try:    
        ip = packet[1]
        ip_bytes = bytes(ip)
        print(f"IHL : {packet[IP].ihl * 4}") 
        sor_add = ip_bytes[12:16]
        print(f"SOR_IP_ADD : {sor_add[0]}.{sor_add[1]}.{sor_add[2]}.{sor_add[3]}") 
    
        des_add = ip_bytes[16:20]
        print(f"DES_IP_ADD : {des_add[0]}.{des_add[1]}.{des_add[2]}.{des_add[3]}") 
    
        print(f"TTL : {ip_bytes[8]}") 
        l4_protocol = ip_bytes[9] 
        print(f"protocol : {l4_pro(l4_protocol)}")
        if l4_protocol ==6 or l4_protocol == 17:
            l4 = packet[2]
            l4_bytes = bytes(l4)
            sor_port = l4_bytes[:2]
            print(f"SOR_PORT : {port_str(sor_port)}")
            des_port = l4_bytes[2:4]
            print(f"DES_PORT : {port_str(des_port)}")
        else:
            print("not tcp or udp")
    except IndexError:
            print(f"{pro_name(et_hex)}")
    
    hexdump(packet)

if __name__ == "__main__":
    fil = sys.argv[1] if len(sys.argv) > 1 else ''
    
sniff(iface="ens33", filter=fil, prn=rrr, count =5)    
