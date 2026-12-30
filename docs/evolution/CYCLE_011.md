# Ciclo 011 — Evolução: captura e análise de tráfego de rede

**Base:** branch `evolution/cycle-010` (HEAD `52a76df`)
**Branch deste ciclo:** `evolution/cycle-011`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O `AGENTS.md` §8 (Análise de tráfego e pacotes) e §16 (Fase 4 — Análise de
tráfego) pedem captura e análise de tráfego de rede. O roadmap do README
coloca como próximo item após o EVO-010: captura e análise de tráfego
(PCAP/PCAPNG).

Este ciclo entrega o módulo `traffic/` com leitura de PCAP, decodificação de
protocolos, filtros e o comando CLI `traffic` (read, stats, live).

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §8 — Análise de tráfego e pacotes | Captura, filtros, decodificação, PCAP, estatísticas | `traffic/` completo |
| §16 — Fase 4 | Captura, filtros, PCAP, PCAPNG, decodificação, fluxos, metadados | Concluído (PCAP leitura + decodificação) |
| README roadmap | Captura e análise de tráfego | Concluído |

Nenhuma mudança incompatível: o comando `traffic` é novo; os comandos
existentes mantêm o comportamento anterior. A `main` continua em `06e63aa`.

## 2. Decisões técnicas

1. **Stdlib apenas.** Leitura PCAP usando `struct`; nenhuma dependência externa
   (scapy, dpkt, etc.) ou privilégios de root para leitura de arquivo.
2. **PCAP padrão.** Suporte a linktype 1 (Ethernet) e 101 (raw IP).
   PCAPNG não é suportado nesta versão (estrutura mais complexa).
3. **Decodificação em camadas.** Ethernet → IPv4 → TCP/UDP → DNS/HTTP. Cada
   camada é decodificada independentemente; falhas em uma camada não impedem
   as demais.
4. **Decodificação best-effort.** Pacotes malformados são ignorados
   silenciosamente; não há erro fatal.
5. **Captura em tempo real.** Requer privilégios de root (raw sockets `AF_PACKET`).
   Quando não disponível, levanta `PrivilegeError` com mensagem clara.
6. **Filtros.** Por host, porta, protocolo e timestamp.
7. **Estatísticas.** Contagem de pacotes, bytes, hosts únicos, portas únicas.
8. **Sem dependência nova.** Apenas stdlib (`struct`, `socket`, `dataclasses`).

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `traffic/__init__.py` | criado | Exportação do módulo de tráfego |
| `traffic/pcap.py` | criado | Leitor PCAP (`read_pcap`, `PcapFile`, `PcapPacket`) |
| `traffic/decoders.py` | criado | Decodificadores Ethernet/IPv4/TCP/UDP/DNS/HTTP |
| `traffic/filters.py` | criado | Filtros por host/porta/protocolo/timestamp, estatísticas |
| `traffic/capture.py` | criado | Captura em tempo real (requer root) |
| `examples/plugins/example_banner_check.py` | mantido | Plugin de exemplo (ciclo anterior) |
| `main.py` | modificado | Comando `traffic`, handler `_run_traffic`, dispatch |
| `CLI/parser.py` | modificado | Subcomando `traffic` com subcomandos read/stats/live |
| `tests/test_pcap.py` | criado | 7 testes do leitor PCAP |
| `tests/test_decoders.py` | criado | 8 testes dos decodificadores |
| `tests/test_traffic_filters.py` | criado | 6 testes dos filtros |
| `README.md` | modificado | Seção Captura e análise de tráfego, roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI main.py tests topology models assessment plugins traffic discovery fingerprint knowledge network examples/
compileall: OK

$ python3 -m unittest discover -s tests
Ran 399 tests in 7.609s

OK
```

Baseline do ciclo anterior: 378 testes. Foram adicionados 21 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- PCAP: leitura válida, magic number inválido, arquivo truncado, timestamp.
- Decodificadores: Ethernet, IPv4, TCP (flags SYN/ACK/FIN/RST), UDP, DNS
  (consulta), HTTP (request e response).
- `decode_packet`: decodificação em camadas (Ethernet+IPv4+TCP, UDP+DNS).
- Filtros: por host, porta, protocolo, timestamp, estatísticas.

Verificação manual em arquivo PCAP de teste:

| Cenário | Resultado observado |
|---|---|
| `traffic stats test.pcap` | 2 pacotes, 1 TCP, 1 UDP, 120 bytes |
| `traffic read test.pcap -v` | Pacote 0: TCP SYN 12345→80; Pacote 1: UDP 5353→53 |
| `traffic read ... --format json\|csv` | JSON/CSV válido |

## 5. Segurança

- Leitura de PCAP é apenas leitura de arquivo; nenhuma operação de rede.
- Captura em tempo real requer root; sem privilégios, erro claro (`PrivilegeError`).
- Não promíscuo por padrão; captura apenas o que a interface fornece.
- Nenhuma dependência nova, `subprocess` ou execução dinâmica.

## 6. Limitações

- PCAPNG não suportado (apenas PCAP padrão).
- Captura em tempo real requer root (raw sockets `AF_PACKET`).
- Decodificação é best-effort; protocolos não reconhecidos são exibidos como bytes brutos.
- Não há reconstrução de sessões TCP nem análise de fluxo avançada.
- VAL-006 (confinamento de `NETWORK_SCANNER_DB_PATH`) e merge dos ciclos
  002–011 continuam como decisões humanas pendentes.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Fase 5 — Avaliação avançada de vulnerabilidades (CVE, verificações especializadas).
3. Fase 6 — Inteligência e relatórios técnicos.
4. Manter decisões humanas pendentes (VAL-006 e merges).
