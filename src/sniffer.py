#!/usr/bin/env python3
import argparse
import datetime
from scapy.all import sniff, Ether, IP, ICMP, ARP
from protocolos.icmp import *
from protocolos.ipv4 import *
from protocolos.arp import *


# -----------------------------
#   ARGUMENTOS
# -----------------------------
def parse_args():
    parser = argparse.ArgumentParser(description="Sniffer simples com struct para ICMP.")
    parser.add_argument("--live", action="store_true", help="Mostra pacotes em tempo real")
    parser.add_argument("--log", action="store_true", help="Guarda pacotes em log.txt")
    parser.add_argument("--livelog", action="store_true", help="Guarda pacotes em log.txt e mostra em tempo real")
    parser.add_argument("--filter", type=str, default="", help="Filtro tipo icmp, ip, arp...")
    parser.add_argument("--iface", type=str, default=None, help="Interface de rede (ex: eth0, wlan0). Omitir para capturar em todas.")
    return parser.parse_args()


# -----------------------------
#   FUNÇÕES AUXILIARES
# -----------------------------
def identificar_protocolo(pkt):
    if ICMP in pkt:
        return "ICMP"
    if ARP in pkt:
        return "ARP"
    if IP in pkt:
        return "IPv4"
    if Ether in pkt:
        return "Ethernet"
    return "DESCONHECIDO"


def escrever_log(texto):
    with open("../data/log.txt", "a") as f:
        f.write(texto + "\n")


# -----------------------------
#   CALLBACK DO SNIFFER
# -----------------------------
def processar_pacote(pkt, mode):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    iface = getattr(pkt, "sniffed_on", "unknown")

    proto = identificar_protocolo(pkt)

    # -----------------------------
    #   CASO ESPECIAL: ICMP
    # -----------------------------
    if proto == "ICMP":
        try:
            ipv4_stats.registar_pacote("ICMP")
        except NameError:
            pass
        icmp_pkt = parse_icmp(pkt, timestamp, iface)
        if mode == "live" or mode == "livelog":
            icmp_pkt.imprimir()
        if mode == "log" or mode == "livelog":
            escrever_log(icmp_pkt.formatar())
        return

    # -----------------------------
    #   CASO ESPECIAL: ARP
    # -----------------------------
    elif proto == "ARP":
        arp_pkt = parse_arp(pkt, timestamp, iface)
        if mode in ["live", "livelog"]:
            arp_pkt.imprimir()
        if mode in ["log", "livelog"]:
            escrever_log(arp_pkt.formatar())
        return

    # -----------------------------
    #   CASO ESPECIAL: IPV4
    # -----------------------------
    elif proto == "IPv4":
        ipv4_pkt = parse_ipv4(pkt, timestamp, iface)
        if mode in ["live", "livelog"]:
            ipv4_pkt.imprimir()
        if mode in ["log", "livelog"]:
            escrever_log(ipv4_pkt.formatar())
        return

    # -----------------------------
    #   OUTROS PROTOCOLOS (NORMAL)
    # -----------------------------
    if mode == "live" or mode == "livelog":
        print(pkt.summary())
    if mode == "log" or mode == "livelog":
        escrever_log(pkt.summary())


# -----------------------------
#   MAIN
# -----------------------------

# Como testar:
# Numa topologia da máquina virtual abrem dois terminais no pc onde vão querer usar o sniffer.
# Num deles dão cd até à src e usam o comando:
#   python3 sniffer.py --live
#   python3 sniffer.py --log
#   python3 sniffer.py --livelog
# No outro terminal, usam o comando ping <ip> ou traceroute -I <ip> para gerar tráfego ICMP,
# ou qualquer atividade de rede para gerar tráfego ARP.

def main():
    args = parse_args()

    if not args.live and not args.log and not args.livelog:
        print("Tens de escolher o modo --live, --log ou --livelog.")
        return

    if args.live:
        mode = "live"
    elif args.log:
        mode = "log"
    elif args.livelog:
        mode = "livelog"

    configurar_log(mode, escrever_log)
    configurar_log_arp(mode, escrever_log)

    print("A capturar pacotes... CTRL+C para parar")
    if args.iface:
        print(f"Interface: {args.iface}")
    if args.filter:
        print(f"Filtro Ativo: {args.filter}")

    try:
        sniff(
            iface=args.iface,
            filter=args.filter,
            store=False,
            prn=lambda pkt: processar_pacote(pkt, mode),
        )

    except KeyboardInterrupt:
        print("\nInterrompido pelo utilizador.")

    finally:
        print("\nSniffer terminado.")
        try:
            if(args.filter == "" or "icmp" in args.filter.lower()):
                icmp_stats.resumo()
        except NameError:
            pass

        try:
            arp_stats.resumo()
        except NameError:
            pass
            
        try:
            ipv4_stats.resumo(mode)
        except NameError:
            pass


if __name__ == "__main__":
    main()

#Capturar Só ICMP: python3 sniffer.py --live --filter "icmp"

#Capturar só ip: python3 sniffer.py --live --filter "host 192.168.1.5"

