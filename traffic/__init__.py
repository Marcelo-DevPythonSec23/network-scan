"""Módulo de captura e análise de tráfego de rede.

Fornece leitura de arquivos PCAP/PCAPNG, decodificação de protocolos
(Ethernet, IPv4, TCP, UDP, DNS, HTTP), filtros e estatísticas de tráfego.

Não requer privilégios de root para leitura de arquivos PCAP existentes.
Captura em tempo real depende de privilégios para raw sockets.
"""

from traffic.pcap import PcapFile, PcapPacket, PcapReadError, read_pcap, iter_packets
from traffic.decoders import (
    EthernetFrame,
    IPv4Packet,
    TCPSegment,
    UDPDatagram,
    DNSQuery,
    HTTPMessage,
    decode_ethernet,
    decode_ipv4,
    decode_tcp,
    decode_udp,
    decode_dns,
    decode_http,
    decode_packet,
)

__all__ = [
    "PcapFile",
    "PcapPacket",
    "PcapReadError",
    "read_pcap",
    "iter_packets",
    "EthernetFrame",
    "IPv4Packet",
    "TCPSegment",
    "UDPDatagram",
    "DNSQuery",
    "HTTPMessage",
    "decode_ethernet",
    "decode_ipv4",
    "decode_tcp",
    "decode_udp",
    "decode_dns",
    "decode_http",
    "decode_packet",
]
