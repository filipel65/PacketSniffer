import datetime
from email.mime import base
import time
from scapy.all import sniff, Ether, IP, ICMP

icmp_requests = {}

class ICMPPacket:
    def __init__(self, timestamp, iface, src_mac, dst_mac,
                 src_ip, dst_ip, length, icmp_type, icmp_code,
                 checksum, identifier, sequence, payload_size,
                 ttl, ip_flags, description, rtt = None):
        
        self.timestamp = timestamp
        self.iface = iface
        self.src_mac = src_mac
        self.dst_mac = dst_mac
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.length = length

        # ICMP-specific
        self.type = icmp_type
        self.code = icmp_code
        self.checksum = checksum
        self.identifier = identifier
        self.sequence = sequence
        self.payload_size = payload_size
        self.ttl = ttl
        self.ip_flags = ip_flags
        self.description = description
        self.rtt = rtt

    def formatar(self):
        base = (
        f"[{self.timestamp}][{self.description}]"
        f"IP {self.src_ip} -> {self.dst_ip} "
        f"id={self.identifier} seq={self.sequence} "
        f"ttl={self.ttl} payload={self.payload_size}B "
        )
        if self.rtt is not None:
            base += f"RTT={self.rtt:.2f} ms"
        return base

    def imprimir(self):
        print(self.formatar())
        

        

class ICMPStats:
    def __init__(self):
        self.requests = 0
        self.replies = 0
        self.errors = 0
        self.rtts = []  # lista de RTTs em ms

    def registar_request(self):
        self.requests += 1

    def registar_reply(self, rtt):
        self.replies += 1
        if rtt is not None:
            self.rtts.append(rtt)
    

    def registar_erro(self):
        self.errors += 1

    def resumo(self):

        if self.rtts:
            rtt_min = min(self.rtts)
            rtt_max = max(self.rtts)
            rtt_avg = sum(self.rtts) / len(self.rtts)
        else:
            rtt_min = rtt_max = rtt_avg = None

        print("\n===== Estatísticas ICMP =====")
        print(f"Requests: {self.requests}")
        print(f"Replies: {self.replies}")
        print(f"Erros ICMP: {self.errors}")

        if rtt_min is not None:
            print(f"RTT mínimo: {rtt_min:.2f} ms")
            print(f"RTT máximo: {rtt_max:.2f} ms")
            print(f"RTT médio: {rtt_avg:.2f} ms")
        else:
            print("Sem RTTs registados.")

icmp_stats = ICMPStats()


def parse_icmp(pkt, timestamp, iface):
    icmp = pkt[ICMP]
    ip = pkt[IP]
    
    icmp_type = icmp.type
    icmp_code = icmp.code
    identifier = getattr(icmp, "id", None)
    sequence = getattr(icmp, "seq", None)
    payload_size = len(icmp.payload.original) if hasattr(icmp.payload, "original") else 0


    # Identificar tipo de mensagem
    if icmp.type == 8 and icmp.code == 0:
        
        desc = "ICMP Echo Request"
        icmp_stats.registar_request()
    
    elif icmp.type == 0 and icmp.code == 0:
        desc = "ICMP Echo Reply"
    

    elif icmp.type == 3:
        desc = f"Destination Unreachable (code={icmp.code})"
        icmp_stats.registar_erro()
    elif icmp.type == 11:
        desc = "Time Exceeded"
        icmp_stats.registar_erro()
    else:
        desc = f"ICMP type={icmp.type} code={icmp.code}"

    payload_size = len(icmp.payload.original) if hasattr(icmp.payload, "original") else 0

    pkt_obj = ICMPPacket(
        timestamp=timestamp,
        iface=iface,
        src_mac=pkt[Ether].src,
        dst_mac=pkt[Ether].dst,
        src_ip=ip.src,
        dst_ip=ip.dst,
        length=len(pkt),
        icmp_type=icmp.type,
        icmp_code=icmp.code,
        checksum=icmp.chksum,
        identifier=getattr(icmp, "id", None),
        sequence=getattr(icmp, "seq", None),
        payload_size=payload_size,
        ttl=ip.ttl,
        ip_flags=ip.flags,
        description=desc
    )
    # Guardar Echo Request
    if icmp_type == 8 and icmp_code == 0:
        chave = (identifier, sequence, ip.src, ip.dst)
        icmp_requests[chave] = time.time()

    # Associar Echo Reply ao Request
    if icmp_type == 0 and icmp_code == 0:
        chave = (identifier, sequence, ip.dst, ip.src)

        if chave in icmp_requests:
            rtt = (time.time() - icmp_requests[chave]) * 1000
            pkt_obj.rtt = rtt

            icmp_stats.registar_reply(rtt)

            del icmp_requests[chave]
        else:
            # Reply sem request correspondente
            icmp_stats.registar_reply(None)

    return pkt_obj
