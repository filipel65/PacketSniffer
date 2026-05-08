from scapy.all import IP, Ether

# protocolos ipv4 mais comuns, para traduzir isto para ser legivel !!! 
PROTOCOLOS_IPV4 = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    89: "OSPF"
}

#estrutura de dados     --> RESPONSAVEL POR REPRESENTAR CADA PACOTE DE FORMA ESTRUTURADA.
class IPv4Packet:
    #construtor, guardams aqui as variaveis
    def __init__(self, timestamp, iface, src_mac, dst_mac,
                 src_ip, dst_ip, length, ttl, proto_num, flags, frag, identification):
        
        self.timestamp = timestamp
        self.iface = iface  #interface
        self.src_mac = src_mac  #endereço mac origem
        self.dst_mac = dst_mac  #endereço destino mac
        self.src_ip = src_ip    #endereço ip origem
        self.dst_ip = dst_ip    #endereçi ip destino
        self.length = length    #tamanho do endereço
        
        self.ttl = ttl         # time to live
        self.proto_num = proto_num  # numero do protocolo
        #aqui converte o numero para uma string para se perceber 
        self.proto_name = PROTOCOLOS_IPV4.get(proto_num, str(proto_num))
        self.flags = flags  
        self.frag = frag
        self.identification = identification
        
        #resumo do conteudo 
        self.description = f"IPv4 (Carrega {self.proto_name})"

        #devolve uma string bonita para imprimir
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

    def resumo(self, mode):
        if self.total > 0:
            texto = (
                "===== Estatísticas IPv4 =====\n"
                f"Total de Pacotes IPv4: {self.total}\n"
                f"  -> Carregavam TCP: {self.tcp}\n"
                f"  -> Carregavam UDP: {self.udp}\n"
                f"  -> Carregavam ICMP: {self.icmp}\n"
                f"  -> Carregavam Outros: {self.outros}\n"
            )

            if mode in ["live", "livelog"]:
                print("\n" + texto.strip())

            if mode in ["log", "livelog"]:
                with open("../data/log.txt", "a") as f:
                    f.write("\n" + texto)


ipv4_stats = IPv4Stats()

def parse_ipv4(pkt, timestamp, iface):
    #isolamos a camada IP
    ip = pkt[IP]
    
    #tentamos ler os MAC Adresses
    # Extração de endereços MAC ----> Ethernet
    mac_src = pkt[Ether].src if Ether in pkt else "N/A"
    mac_dst = pkt[Ether].dst if Ether in pkt else "N/A"

    # cria objeto do pacote com os dados tirados do scappy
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
    
    #devolvemos o objeto 
    return pkt_obj