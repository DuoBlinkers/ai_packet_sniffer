# capture/sniffer.py
from scapy.all import sniff, IP
import queue, time

def handle_packet(pkt, out_q):
    try:
        src = None
        dst = None

        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst

        pkt_dict = {
            "timestamp": time.time(),
            "src": src,
            "dst": dst,
            "proto": pkt.lastlayer().name,
            "length": len(pkt),
            "is_ipv4": IP in pkt
        }

        out_q.put(pkt_dict)
    except Exception as e:
        pass

def start_sniffer(out_q, iface=None):
    print(f"Starting sniffer on interface: {iface}")
    sniff(prn=lambda pkt: handle_packet(pkt, out_q), iface=iface, store=False)
