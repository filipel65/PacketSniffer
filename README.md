# ProjetoRC
# Sniffer de Rede em Python

Projeto desenvolvido em Python para captura e análise de pacotes de rede em tempo real, com suporte a protocolos **ICMP**, **ARP** e **IPv4**.  
O sniffer permite visualizar pacotes diretamente no terminal, guardar logs em ficheiro, aplicar filtros de captura e gerar estatísticas de tráfego.

Código principal: `sniffer.py`

---

# Funcionalidades

- Captura de pacotes em tempo real
- Suporte aos protocolos:
  - ICMP
  - ARP
  - IPv4
  - Ethernet
- Sistema de logs
- Filtros BPF (`icmp`, `host`, etc.)
- Estatísticas finais de captura
- Parsing personalizado dos protocolos
- Arquitetura modular

---

# Estrutura do Projeto

```text
project/
│
├── src/
│   ├── sniffer.py
│   └── protocolos/
│       ├── icmp.py
│       ├── ipv4.py
│       └── arp.py
│
├── data/
│   └── log.txt
│
└── README.md
```

---

# Dependências

O projeto utiliza:

- Python 3
- Scapy

## Instalação das dependências

### Linux

```bash
pip install scapy
```

### Debian / Ubuntu

Caso o Scapy necessite de bibliotecas adicionais:

```bash
sudo apt update
sudo apt install python3-pip
pip install scapy
```

---

# Permissões

Captura de pacotes normalmente requer permissões de administrador/root.

Executar com:

```bash
sudo python3 sniffer.py --live
```

---

# Modos de Execução

O programa possui 3 modos principais:

| Modo | Descrição |
|---|---|
| `--live` | Mostra os pacotes em tempo real |
| `--log` | Guarda os pacotes em `log.txt` |
| `--livelog` | Mostra os pacotes e guarda em log |

---

# Como Executar

Entrar na pasta `src`:

```bash
cd src
```

---

## Captura em Tempo Real

```bash
python3 sniffer.py --live
```

---

## Guardar em Log

```bash
python3 sniffer.py --log
```

---

## Tempo Real + Log

```bash
python3 sniffer.py --livelog
```

---

# Sistema de Filtros

O programa suporta filtros através do argumento:

```bash
--filter
```

Os filtros seguem a sintaxe BPF (Berkeley Packet Filter), utilizada pelo Scapy/libpcap.

---

## Exemplos de Filtros

### Capturar apenas ICMP

```bash
python3 sniffer.py --live --filter "icmp"
```

---

### Capturar apenas ARP

```bash
python3 sniffer.py --live --filter "arp"
```

---

### Capturar tráfego de um host específico

```bash
python3 sniffer.py --live --filter "host 192.168.1.5"
```

---

### Capturar apenas pacotes IP

```bash
python3 sniffer.py --live --filter "ip"
```

---

### Capturar numa porta específica

```bash
python3 sniffer.py --live --filter "port 80"
```

---

# Como Selecionar a Interface de Rede

Atualmente o sniffer utiliza a interface padrão do sistema operativo.

No ficheiro `sniffer.py`, a captura é iniciada com:

```python
sniff(
    filter=args.filter,
    store=False,
    prn=lambda pkt: processar_pacote(pkt, mode),
)
```

Para escolher uma interface específica, pode ser adicionada a opção `iface`.

Exemplo:

```python
sniff(
    iface="eth0",
    filter=args.filter,
    store=False,
    prn=lambda pkt: processar_pacote(pkt, mode),
)
```

---

## Descobrir Interfaces Disponíveis

### Linux

```bash
ip a
```

ou

```bash
ifconfig
```

---

## Exemplos Comuns

| Interface | Descrição |
|---|---|
| `eth0` | Ethernet |
| `wlan0` | Wi-Fi |
| `lo` | Loopback |

---

# Funcionamento Interno

O programa segue a seguinte lógica:

1. O utilizador escolhe o modo de execução.
2. O Scapy inicia a captura de pacotes.
3. Cada pacote é enviado para `processar_pacote()`.
4. O protocolo é identificado:
   - ICMP
   - ARP
   - IPv4
   - Ethernet
5. O parser correspondente processa o pacote.
6. O resultado é:
   - mostrado no terminal,
   - guardado em log,
   - ou ambos.

---

# Protocolos Implementados

## ICMP

O módulo ICMP:

- interpreta pacotes ICMP,
- apresenta informações formatadas,
- gera estatísticas de tráfego ICMP.

Exemplos:
- Echo Request
- Echo Reply
- Traceroute (`Time Exceeded`)

---

## ARP

O protocolo ARP (*Address Resolution Protocol*) é responsável por mapear endereços IP em endereços MAC na rede local. A troca característica é composta por dois passos:

1. **ARP Request** — emitido em broadcast, pergunta "quem tem o IP X?"
2. **ARP Reply** — resposta unicast do dono do IP, indicando o seu MAC

O sniffer identifica e distingue estas duas operações, associando cada Reply ao Request correspondente e construindo uma tabela IP → MAC aprendida durante a captura.

### Campos capturados

- Timestamp
- Interface
- Operação (Request / Reply)
- MAC Ethernet origem e destino
- IP e MAC ARP origem e destino
- Tamanho do pacote

### Exemplo de output

```
[2026-05-08 10:00:00][eth0][ARP Request (who has 10.0.0.2? tell 10.0.0.1)] MAC aa:bb:cc:dd:ee:ff -> ff:ff:ff:ff:ff:ff | 10.0.0.1 (aa:bb:cc:dd:ee:ff) -> 10.0.0.2 (00:00:00:00:00:00) | len=42B
[2026-05-08 10:00:00][eth0][ARP Reply (10.0.0.2 is at 11:22:33:44:55:66)] MAC 11:22:33:44:55:66 -> aa:bb:cc:dd:ee:ff | 10.0.0.2 (11:22:33:44:55:66) -> 10.0.0.1 (aa:bb:cc:dd:ee:ff) | len=42B
```

### Capturar apenas ARP

```bash
sudo python3 sniffer.py --live --filter "arp"
```

### Estatísticas no final da captura

```
===== Estatísticas ARP =====
Requests: 3
Replies: 3

===== Tabela ARP Inferida =====
10.0.0.1  →  aa:bb:cc:dd:ee:ff
10.0.0.2  →  11:22:33:44:55:66
```

### Gerar tráfego ARP

Qualquer `ping` para um host na rede local desencadeia automaticamente trocas ARP:

```bash
ping 10.0.0.2
```

---

## IPv4

O módulo IPv4:

- interpreta cabeçalhos IPv4,
- mostra:
  - IP origem
  - IP destino
  - TTL
  - protocolo encapsulado

---

# Logs

Os logs são guardados em:

```text
data/log.txt
```

Cada entrada inclui:

- timestamp
- protocolo
- informações formatadas do pacote

---

# Estatísticas

Ao terminar o programa (`CTRL+C`), o sniffer apresenta um resumo estatístico dos protocolos capturados.

Exemplo:

```text
Resumo ICMP:
- Echo Requests: X
- Echo Replies: Y

Resumo ARP:
- Requests: X
- Replies: Y
```

---

# Como Gerar Tráfego para Testes

## ICMP

```bash
ping 8.8.8.8
```

ou

```bash
traceroute -I 8.8.8.8
```

---

## ARP

Qualquer comunicação na rede local gera ARP automaticamente.

Também pode usar:

```bash
arp -a
```

---

# Possíveis Melhorias Futuras

- Seleção de interface via argumento CLI
- Exportação para `.pcap`
- Interface gráfica
- Suporte TCP/UDP
- Deteção de ataques
- Estatísticas em tempo real
- Multithreading

---

# Autor

Projeto académico desenvolvido em Python utilizando Scapy para análise e captura de tráfego de rede.
