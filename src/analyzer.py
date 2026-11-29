from scapy.all import sniff

def handle(packet):
    print(packet.summary())

sniff(prn=handle, count=10)