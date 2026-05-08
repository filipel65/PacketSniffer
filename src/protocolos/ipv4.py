from scapy.all import IP, Ether

# protocolos ipv4 mais comuns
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
        
        #resumo do conteudo 
        self.description = f"IPv4 (Carrega {self.proto_name})"

    def formatar(self):
        return (
            f"[{self.timestamp}][{self.iface}][{self.description}] "
            f"MAC: {self.src_mac} -> {self.dst_mac} | "
            f"IP: {self.src_ip} -> {self.dst_ip} | "
            f"id={self.identification} ttl={self.ttl} len={self.length}B"
        )

    def imprimir(self):
        print(self.formatar())

#Estatisticas ipv4
class IPv4Stats:
    def __init__(self):
        self.total = 0
        self.tcp = 0
        self.udp = 0
        self.icmp = 0
        self.outros = 0

    def registar_pacote(self, proto_name):
        self.total += 1
        if proto_name == "TCP":
            self.tcp += 1
        elif proto_name == "UDP":
            self.udp += 1
        elif proto_name == "ICMP":
            self.icmp += 1
        else:
            self.outros += 1

    def resumo(self):
        if self.total > 0:
            print("\n===== Estatísticas IPv4 =====")
            print(f"Total de Pacotes IPv4: {self.total}")
            print(f"  -> Carregavam TCP: {self.tcp}")
            print(f"  -> Carregavam UDP: {self.udp}")
            print(f"  -> Carregavam ICMP: {self.icmp}")
            print(f"  -> Carregavam Outros: {self.outros}")


ipv4_stats = IPv4Stats()

def parse_ipv4(pkt, timestamp, iface):
    ip = pkt[IP]
    
    # Extração de endereços MAC ----> Ethernet
    mac_src = pkt[Ether].src if Ether in pkt else "N/A"
    mac_dst = pkt[Ether].dst if Ether in pkt else "N/A"

    # cria objeto do pacote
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
    
    # regista o pacote nas estatistcas
    ipv4_stats.registar_pacote(pkt_obj.proto_name)
    
    return pkt_obj