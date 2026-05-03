from scapy.all import IP, Ether

# Protoclos IPV4 mais comuns !!! 
PROTOCOLOS_IPV4 = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    89: "OSPF"
}

class IPv4Packet:
    def __init__(self, timestamp, iface, src_mac, dst_mac,
                 src_ip, dst_ip, length, ttl, proto_num, flags, frag, identification):
        
        self.timestamp = timestamp
        self.iface = iface
        self.src_mac = src_mac
        self.dst_mac = dst_mac
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.length = length
        
        self.ttl = ttl
        self.proto_num = proto_num
        self.proto_name = PROTOCOLOS_IPV4.get(proto_num, str(proto_num))
        self.flags = flags
        self.frag = frag
        self.identification = identification
        
        #Reusmo dos pacotes !!  
        self.description = f"IPv4 (Carrega {self.proto_name})"

    def formatar(self):
        return (
            f"[{self.timestamp}][{self.description}] "
            f"MAC: {self.src_mac} -> {self.dst_mac} | "
            f"IP: {self.src_ip} -> {self.dst_ip} | "
            f"id={self.identification} ttl={self.ttl} len={self.length}B"
        )

    def imprimir(self):
        print(self.formatar())


def parse_ipv4(pkt, timestamp, iface):
    ip = pkt[IP]
    
    # Para o caso de vir noutra coisa que nao Ethernet
    mac_src = pkt[Ether].src if Ether in pkt else "N/A"
    mac_dst = pkt[Ether].dst if Ether in pkt else "N/A"

    pkt_obj = IPv4Packet(
        timestamp=timestamp,
        iface=iface,
        src_mac=mac_src,
        dst_mac=mac_dst,
        src_ip=ip.src,
        dst_ip=ip.dst,
        length=len(pkt),
        ttl=ip.ttl,
        proto_num=ip.proto,
        flags=ip.flags,
        frag=ip.frag,
        identification=ip.id
    )
    
    return pkt_obj