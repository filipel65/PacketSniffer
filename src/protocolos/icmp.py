import time
import threading
from scapy.all import Ether, IP, ICMP

# ============================
#   Tabelas de Estado ICMP
# ============================

# Echo Requests pendentes
# chave = (id, seq, src_ip, dst_ip)
icmp_requests = {}

# Erros ICMP capturados (não associados a nenhum request específico)
# lista de tuplos (type, code)
icmp_error_pool = []

# Timeout para considerar request perdido (segundos)
REQUEST_TIMEOUT = 3.0


# ============================
#   Sistema de Output
# ============================

_mode = "live"
_log_func = None

def configurar_log(mode, log_func):
    global _mode, _log_func
    _mode = mode
    _log_func = log_func

def _notificar(msg):
    if _mode in ("live", "livelog"):
        print(msg)
    if _mode in ("log", "livelog") and _log_func:
        _log_func(msg)


# ============================
#   Classe ICMPPacket
# ============================

class ICMPPacket:
    def __init__(self, timestamp, iface, src_mac, dst_mac,
                 src_ip, dst_ip, length, icmp_type, icmp_code,
                 checksum, identifier, sequence, payload_size,
                 ttl, ip_flags, description, rtt=None):

        self.timestamp = timestamp
        self.iface = iface
        self.src_mac = src_mac
        self.dst_mac = dst_mac
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.length = length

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
            f"[{self.timestamp}][{self.iface}][{self.description}] "
            f"MAC {self.src_mac} -> {self.dst_mac} | "
            f"IP {self.src_ip} -> {self.dst_ip} | "
            f"id={self.identifier} seq={self.sequence} "
            f"ttl={self.ttl} len={self.length}B payload={self.payload_size}B"
        )
        if self.rtt is not None:
            base += f" RTT={self.rtt:.2f} ms"
        return base

    def imprimir(self):
        print(self.formatar())


# ============================
#   Estatísticas ICMP
# ============================

class ICMPStats:
    def __init__(self):
        self.requests = 0
        self.replies = 0
        self.errors = 0
        self.rtts = []
        self.lost = 0   # <--- apenas perdas reais (sem erro ICMP)

    def registar_request(self):
        self.requests += 1

    def registar_reply(self, rtt):
        self.replies += 1
        if rtt is not None:
            self.rtts.append(rtt)

    def registar_erro(self):
        self.errors += 1

    def registar_perda(self):   # <--- só usado quando NÃO há erro ICMP
        self.lost += 1

    def resumo(self):
        if self.requests > 0:
            perda = (self.lost / self.requests) * 100
        else:
            perda = 0

        if self.rtts:
            rtt_min = min(self.rtts)
            rtt_max = max(self.rtts)
            rtt_avg = sum(self.rtts) / len(self.rtts)
        else:
            rtt_min = rtt_max = rtt_avg = None

        
        #Por as estatisticas a ir para log
        _notificar("\n===== Estatísticas ICMP =====")
        _notificar(f"Requests: {self.requests}")
        _notificar(f"Replies: {self.replies}")
        _notificar(f"Erros ICMP: {self.errors}")
        _notificar(f"Perdas confirmadas: {self.lost}")
        _notificar(f"Perda: {perda:.2f}%")
        if rtt_min is not None:
            _notificar(f"RTT mínimo: {rtt_min:.2f} ms")
            _notificar(f"RTT máximo: {rtt_max:.2f} ms")
            _notificar(f"RTT médio: {rtt_avg:.2f} ms")
        else:
            _notificar("Sem RTTs registados.")


icmp_stats = ICMPStats()





# ============================
#   Thread de Timeouts
# ============================

def timeout_thread():
    while True:
        agora = time.time()
        expirados = []

        # Encontrar requests expirados
        for chave, t0 in list(icmp_requests.items()):
            if agora - t0 > REQUEST_TIMEOUT:
                expirados.append(chave)

        # Processar expirados
        for chave in expirados:
            id_, seq, src, dst = chave

            _notificar(f"[INFO] Echo Request para {dst} expirou sem resposta.")

            # Se houver erros ICMP disponíveis, associamos um
            if icmp_error_pool:
                etype, ecode = icmp_error_pool.pop(0)

                if etype == 11:
                    _notificar("       Possível causa: TTL excedido (Time Exceeded)")
                elif etype == 3:
                    if ecode == 0:
                        _notificar("       Possível causa: Network Unreachable")
                    elif ecode == 1:
                        _notificar("       Possível causa: Host Unreachable")
                    elif ecode == 10:
                        _notificar("       Possível causa: Administratively Prohibited (Firewall)")
                    elif ecode == 4:
                        _notificar("       Possível causa: Fragmentation Needed (MTU insuficiente)")
                    else:
                        _notificar(f"       ICMP Destination Unreachable (code={ecode})")

                # ❗ NÃO conta como perda — erro explícito
            else:
                _notificar("       Possível perda de pacote ou destino inacessível.")
                icmp_stats.registar_perda()   # <--- só aqui conta como perda

            # Remover request expirado
            del icmp_requests[chave]

        time.sleep(0.2)


# Iniciar thread
threading.Thread(target=timeout_thread, daemon=True).start()


# ============================
#   Função principal: parse_icmp
# ============================

def parse_icmp(pkt, timestamp, iface):
    icmp = pkt[ICMP]
    ip = pkt[IP]

    icmp_type = icmp.type
    icmp_code = icmp.code
    identifier = getattr(icmp, "id", None)
    sequence = getattr(icmp, "seq", None)
    payload_size = len(icmp.payload.original) if hasattr(icmp.payload, "original") else 0

    # Descrição humana
    if icmp_type == 8:
        desc = "ICMP Echo Request"
    elif icmp_type == 0:
        desc = "ICMP Echo Reply"
    elif icmp_type == 11:
        desc = "ICMP Time Exceeded"
    elif icmp_type == 3:
        desc = f"ICMP Destination Unreachable (code={icmp_code})"
    else:
        desc = f"ICMP type={icmp_type} code={icmp_code}"

    pkt_obj = ICMPPacket(
        timestamp=timestamp,
        iface=iface,
        src_mac=pkt[Ether].src,
        dst_mac=pkt[Ether].dst,
        src_ip=ip.src,
        dst_ip=ip.dst,
        length=len(pkt),
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        checksum=icmp.chksum,
        identifier=identifier,
        sequence=sequence,
        payload_size=payload_size,
        ttl=ip.ttl,
        ip_flags=ip.flags,
        description=desc
    )

    # ============================
    #   Echo Request
    # ============================

    if icmp_type == 8:
        chave = (identifier, sequence, ip.src, ip.dst)
        icmp_requests[chave] = time.time()
        icmp_stats.registar_request()

    # ============================
    #   Echo Reply
    # ============================

    elif icmp_type == 0:
        chave = (identifier, sequence, ip.dst, ip.src)

        if chave in icmp_requests:
            rtt = (time.time() - icmp_requests[chave]) * 1000
            pkt_obj.rtt = rtt
            icmp_stats.registar_reply(rtt)

            del icmp_requests[chave]
        else:
            icmp_stats.registar_reply(None)

    # ============================
    #   ICMP Errors
    # ============================

    elif icmp_type in (3, 11):
        icmp_stats.registar_erro()
        icmp_error_pool.append((icmp_type, icmp_code))

    return pkt_obj
