from scapy.all import Ether, ARP


# ============================
#   Tabela de Matching ARP
# ============================

# set de requests pendentes
# chave = (src_ip, dst_ip)
arp_requests = set()


# ============================
#   Tabela ARP Inferida
# ============================

# chave = IP, valor = MAC
arp_table = {}


# ============================
#   Classe ARPPacket
# ============================

class ARPPacket:
    def __init__(self, timestamp, iface, src_mac, dst_mac,
                 hwsrc, hwdst, src_ip, dst_ip,
                 operation, length, description):

        self.timestamp = timestamp
        self.iface = iface
        self.src_mac = src_mac      # MAC Ethernet origem
        self.dst_mac = dst_mac      # MAC Ethernet destino
        self.hwsrc = hwsrc          # MAC ARP origem
        self.hwdst = hwdst          # MAC ARP destino
        self.src_ip = src_ip        # IP origem
        self.dst_ip = dst_ip        # IP destino
        self.operation = operation  # 1=Request, 2=Reply
        self.length = length
        self.description = description

    def formatar(self):
        return (
            f"[{self.timestamp}][{self.iface}][{self.description}] "
            f"MAC {self.src_mac} -> {self.dst_mac} | "
            f"{self.src_ip} ({self.hwsrc}) -> "
            f"{self.dst_ip} ({self.hwdst}) | "
            f"len={self.length}B"
        )

    def imprimir(self):
        print(self.formatar())


# ============================
#   Classe ARPStats
# ============================

class ARPStats:
    def __init__(self):
        self.requests = 0
        self.replies = 0

    def registar_request(self):
        self.requests += 1

    def registar_reply(self):
        self.replies += 1

    def resumo(self):
        _notificar_arp("\n===== Estatísticas ARP =====")
        _notificar_arp(f"Requests: {self.requests}")
        _notificar_arp(f"Replies: {self.replies}")

        _notificar_arp("\n===== Tabela ARP por Dispositivo =====")
        if arp_table:
            for device_ip, mappings in arp_table.items():
                _notificar_arp(f"\nDispositivo {device_ip}:")
                if mappings:
                    for ip, mac in mappings.items():
                        _notificar_arp(f"  {ip}  →  {mac}")
                else:
                    _notificar_arp("  (sem mapeamentos aprendidos)")
        else:
            _notificar_arp("Nenhum dispositivo observado.")


arp_stats = ARPStats()


# ============================
#   Sistema de Output ARP
# ============================

_arp_mode = "live"
_arp_log_func = None

def configurar_log_arp(mode, log_func):
    global _arp_mode, _arp_log_func
    _arp_mode = mode
    _arp_log_func = log_func

def _notificar_arp(msg):
    if _arp_mode in ("live", "livelog"):
        print(msg)
    if _arp_mode in ("log", "livelog") and _arp_log_func:
        _arp_log_func(msg)


# ============================
#   Função principal: parse_arp
# ============================

def parse_arp(pkt, timestamp, iface):
    arp = pkt[ARP]

    op = arp.op
    if op == 1:
        desc = f"ARP Request (who has {arp.pdst}? tell {arp.psrc})"
    elif op == 2:
        desc = f"ARP Reply ({arp.psrc} is at {arp.hwsrc})"
    else:
        desc = f"ARP op={op}"

    pkt_obj = ARPPacket(
        timestamp=timestamp,
        iface=iface,
        src_mac=pkt[Ether].src,
        dst_mac=pkt[Ether].dst,
        hwsrc=arp.hwsrc,
        hwdst=arp.hwdst,
        src_ip=arp.psrc,
        dst_ip=arp.pdst,
        operation=op,
        length=len(pkt),
        description=desc
    )

    # ============================
    #   Request
    # ============================

    if op == 1:
        chave = (arp.psrc, arp.pdst)
        arp_requests.add(chave)
        arp_table.setdefault(arp.psrc, {})  # regista o dispositivo
        arp_stats.registar_request()

    # ============================
    #   Reply
    # ============================

    elif op == 2:
        chave = (arp.pdst, arp.psrc)  # invertido: quem perguntou -> quem respondeu

        if chave in arp_requests:
            arp_requests.discard(chave)  # remove do set, já não é necessário

        arp_table.setdefault(arp.pdst, {})[arp.psrc] = arp.hwsrc  # requester aprende o respondente
        arp_table.setdefault(arp.psrc, {})[arp.pdst] = arp.hwdst  # respondente aprende o requester
        arp_stats.registar_reply()

    return pkt_obj