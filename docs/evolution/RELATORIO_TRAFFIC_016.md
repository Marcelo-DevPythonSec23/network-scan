# Relatório de evolução 016: plataforma de análise de tráfego

| | |
|---|---|
| Data | 2026-12-31 |
| Branch | `evolution/traffic-analysis-platform-v2` |
| Base | `5dedfdd` |
| Especificação | [`AGENTS.md`](../../AGENTS.md) |
| Situação | Implementado e testado na árvore de trabalho; **sem commit** |

## 1. Escopo

1. **Etapa 1**: base de dissectors, com interface de plugins, IPv6, ICMP e ARP, e
   DNS, HTTP e TLS lidos do stream remontado.
2. **Itens parciais**: completar o que o levantamento anterior marcou como parcial e
   torná-lo configurável.
3. **Registro**: testes e documentação de tudo.

Os itens "não começados" do levantamento ficaram fora e estão na seção 7.

## 2. Alterações por área

| § | Antes | Agora |
|---|---|---|
| 2, 16 | ASan/UBSan no C | Também Valgrind (`make valgrind`) e fuzzing dos decodificadores Python |
| 3 | Captura em lote, por tempo ou pacotes | `traffic monitor`: fila limitada, contrapressão, limites por tamanho, rotação, perdas separadas, latências, encerramento limpo |
| 4 | IPv4/TCP/UDP; IPv6 só em `follow` | 802.3, QinQ, SLL v1/v2, ARP, ICMP, ICMPv6/NDP, SCTP; IPv6 em todos os comandos |
| 5.1 | DNS por pacote, só UDP | Todas as seções, tipos comuns, EDNS, UDP e TCP |
| 5.2 | HTTP pela primeira linha do pacote | Mensagens completas do stream: chunked, trailers, pipelining, lacunas |
| 5.3 | ClientHello por pacote | ServerHello, certificados, alertas; anunciado, selecionado e negociado separados |
| 5.5 | Inexistente | Contratos, registro, `decode_as`, desativação e plugins |
| 7 | SHB/IDB/EPB/SPB, arquivo inteiro na memória | NRB, ISB, DSB, comentários, leitura incremental e escrita |
| 9 | Heurísticas sem grau de certeza | 50 regras com tipo, confiança, limitações e alternativas |
| 10 | Latência DNS | HTTP, TLS, TCP, percentis, ociosidade, rajadas, eventos em ordem |
| 11 | Heurística própria de retransmissão | Contadores da remontagem, sentidos, estado, sessões e agregações |
| 15 | JSON/CSV/texto | `save` em PCAP/PCAPNG; CSV protegido contra fórmulas |
| 18, 19 | tshark só para TCP | Também IP, UDP, DNS, HTTP, TLS e fluxos |

### Configurável

`--config` controla dissectors, regras, severidades, limiares, política de
sobreposição, tempos, nomes de serviço e limites do pipeline. Erros de digitação são
recusados com o caminho da chave. Ver
[Configuração](../TRAFFIC_ANALYSIS.md#configuração).

### Mudanças de comportamento

Nenhum comando ou opção foi removido. As diferenças que um consumidor pode notar:

- `flows`, `debug` e `export` analisam a captura inteira e só depois selecionam. Os
  contadores são da conexão completa, e não apenas dos pacotes filtrados.
- `debug --bpf` e `export --bpf` passam a selecionar conexões. Em `follow`, o BPF
  continua restringindo a entrada.
- Contadores de retransmissão podem mudar: a heurística antiga foi substituída.
- `--protocol tls` antes testava o byte errado do quadro e não era confiável.
- No JSON, chaves foram acrescentadas e as anteriores mantidas. No CSV, colunas
  novas ficam no fim; células iniciadas por `=`, `+`, `-` ou `@` ganham apóstrofo.
- O texto de `read` e `debug` mudou. Para automação, use JSON.

## 3. Defeitos encontrados e corrigidos

| Defeito | Como apareceu |
|---|---|
| Filtro `tls` testava o byte 0 do quadro Ethernet | Revisão do código |
| `flows` e `debug` ignoravam IPv6 | Levantamento |
| Selecionar pacotes antes de analisar criava falsos achados | Revisão; coberto por teste |
| No `monitor`, rede quieta impedia a conclusão de conexões encerradas | Teste ao vivo |
| CSV permitia fórmulas vindas da rede | Revisão; coberto por teste |

## 4. Testes e resultados

Ambiente: Linux, Python 3.12.3, tshark 4.2.2, libpcap 1.10.4, OpenSSL 3.0.13.

| Verificação | Resultado |
|---|---|
| Suíte completa | **684 testes, todos aprovados** (311 unitários, 373 de integração; eram 597) |
| Testes de tráfego em Python 3.10 | 198 aprovados, 3 ignorados (sem o componente nativo) |
| Testes de tráfego sem o componente nativo | 198 aprovados, 3 ignorados |
| Regras de diagnóstico | 50 de 50 com caso positivo e negativo, exigidos por teste |
| Fuzzing dos dissectors Python | 480 mil entradas mutadas, nenhuma exceção |
| Valgrind no componente C | 100 mil iterações, 0 erros, 0 vazamentos |
| Diferencial com tshark | Sem divergência nos campos comparados |
| Captura contínua real | Diagnósticos esperados e nenhuma perda, em namespace isolado |
| Duração | @@SOAK@@ |
| Ruff e mypy | Sem erros |

### O que cada arquivo de teste cobre

| Arquivo | Conteúdo |
|---|---|
| `tests/unit/test_traffic_dissect.py` | Entradas válidas, inválidas e truncadas por protocolo; registro; plugins; fuzzing |
| `tests/unit/test_traffic_diagnostics.py` | Casos por regra, configuração, motor incremental, fluxos e tempos |
| `tests/integration/test_traffic_io.py` | Leitura e escrita, configuração, CSV, comandos e pipeline |
| `tests/integration/test_traffic_app_reference.py` | tshark, verdade de campo e captura contínua real |
| `tests/tools/generate_app_captures.py` | Gera `app_traffic.pcap` com servidores DNS, HTTP e TLS reais |
| `tests/tools/live_monitor_probe.py`, `soak_monitor.py` | Captura ao vivo e teste de duração |

### Reproduzir

```bash
make -C native && make -C native sanitize && make -C native valgrind
python3 -m unittest discover -s tests -t .
TRAFFIC_FUZZ_ROUNDS=400000 python3 -m unittest tests.unit.test_traffic_dissect.FuzzTests
unshare -Urn python3 tests/tools/generate_app_captures.py /tmp/app.pcap
python3 tests/tools/soak_monitor.py --seconds 300
python3 benchmarks/traffic_benchmark.py --live --repeats 5 --output docs/benchmarks/traffic_baseline
```

### Limites da validação

- As capturas de referência foram geradas em laboratório, em loopback. **Não houve
  teste com tráfego de uma rede de produção.**
- ICMP, ARP, NDP e SCTP têm testes próprios, sem comparação campo a campo com o tshark.
- Os casos das regras são, em maioria, sintéticos; 18 delas também aparecem em
  tráfego real na captura de referência.
- A CI foi alterada, mas ainda não executada, porque não houve push.

## 5. Desempenho

@@PERF@@

Dados completos em [benchmarks/traffic_baseline.md](../benchmarks/traffic_baseline.md).

## 6. Segurança

- Plugins executam código com os privilégios do processo. Arquivos graváveis por
  qualquer usuário são recusados; isso não substitui confiar na origem.
- Defeito em um dissector é contido e relatado, sem interromper a análise.
- Fila, fluxos, bytes em remontagem, fragmentos e avisos têm teto.
- `save` cria arquivos com permissão 0600, sem sobrescrever por padrão.
- Chaves de sessão embutidas no PCAPNG não são impressas.
- `tests/fixtures/app_traffic.pcap` contém só tráfego sintético; as chaves privadas
  usadas foram descartadas.

## 7. O que não foi feito do `AGENTS.md`

| § | Item | Observação |
|---|---|---|
| 5.2 | HTTP/2 | Só identificado pelo prefácio |
| 5.3 | Descriptografia TLS com `SSLKEYLOGFILE` | A biblioteca padrão não tem AES-GCM: exige nova dependência ou a OpenSSL do sistema. Decisão pendente |
| 5.4 | DHCP, SSH, FTP, SMTP, IMAP, POP3, SNMP, SMB, Kerberos, LDAP, MQTT, WebSocket, QUIC | A base de plugins existe; os dissectors, não. NTP é só exemplo |
| 8.2 | Linguagem de display filters | `--filter` continua com tokens simples |
| 8.3 | Linguagem de filtros de análise | Há só `--rule` e severidade mínima |
| 12 | Topologia e contexto de comunicação | Há agregação por host e serviço, sem grafo nem nomes DNS associados |
| 13 | Correlação de eventos em tempo real | `monitor` agrega achados iguais; não relaciona achados diferentes |
| 14 | Interface interativa (TUI) e comparação de fluxos | Não iniciado |

Parciais remanescentes:

- **§3:** captura contínua validada somente em Linux.
- **§4:** SCTP sem CRC32c nem associações; MLD sem registros.
- **§5.2:** corpos comprimidos (`gzip`, `br`) não são expandidos.
- **§10:** anomalias de tempo dependem de limiar fixo, sem linha de base.
- **§2:** o C cobre só a extração de cabeçalhos TCP/IPv4. A decodificação e a análise
  são Python e definem o teto de vazão.

Ordem sugerida: linguagem de filtros (8.2 e 8.3), correlação (13), topologia (12),
protocolos (5.4), TLS com chaves (5.3) e TUI (14).

## 8. Arquivos

**Criados nesta etapa**

- `traffic/dissect/` (`__init__`, `base`, `registry`, `engine`, `stream`, `core`,
  `dns`, `http`, `tls`, `x509`)
- `traffic/config.py`, `diagnostics.py`, `pipeline.py`, `timing.py`,
  `transactions.py`, `writer.py`
- `reporting/csv_safe.py`, `examples/dissectors/ntp.py`
- Os testes e ferramentas da seção 4, `tests/tools/packets.py` e
  `tests/fixtures/app_traffic.pcap` com o respectivo JSON
- Este relatório

**Alterados nesta etapa**

- `traffic/`: `__init__`, `analysis`, `bpf`, `decoders`, `filters`, `flows`,
  `follow`, `libpcap_backend`, `pcap`, `reassembly`, `segments`
- `CLI/parser.py`, `CLI/commands/traffic.py`, `reporting/report.py`
- `native/Makefile`, `native/.gitignore`, `.github/workflows/ci.yml`
- `benchmarks/traffic_benchmark.py`, `docs/benchmarks/traffic_baseline.*`
- `docs/TRAFFIC_ANALYSIS.md`, `README.md`

`traffic/bpf.py`, `follow.py`, `reassembly.py`, `segments.py`, o componente nativo e
o benchmark foram criados na etapa imediatamente anterior (reassembly, BPF e
benchmark), que também está sem commit.
