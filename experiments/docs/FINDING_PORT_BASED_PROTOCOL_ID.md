# Achado: identificação de protocolo por porta usa a porta efêmera do cliente

Status: **corrigido e validado** (ver seção 7). Campanha `func1`: os três casos
ficam registrados como `FAILED` nos dados brutos originais — isso documenta o
bug tal como encontrado; a correção foi validada à parte, em
`func1_fix_validation` (seção 7), sem sobrescrever esse histórico. Casos
afetados: **THR-038, THR-039, THR-029** (todos `FAILED`, não `ERROR`; a
execução terminou normalmente, só o resultado medido diverge do gabarito).

## 1. Resumo

O NEXUS decide o protocolo de uma conversa TCP/UDP por número de porta em dois
lugares (`traffic/dissect/engine.py` e `traffic/transactions.py`), e os dois
comparam **tanto a porta do servidor quanto a porta efêmera do cliente** contra
tabelas de portas conhecidas, em vez de comparar só a porta do servidor (a que
de fato identifica o serviço num fluxo cliente-servidor).

Porta efêmera é, para este propósito, um número essencialmente arbitrário no
intervalo 1024–65535. Sempre que ela coincide por acaso com uma porta
"conhecida" (3128, 5353, 5355, ...), a heurística erra: classifica tráfego
comum como se fosse o protocolo daquela porta (falso positivo) ou descarta
tráfego legítimo por achar que é outro protocolo (falso negativo). Isso não é
um efeito raro de sorte: com portas efêmeras sequenciais ou um volume grande de
conexões, a colisão é praticamente garantida.

## 2. THR-038 e THR-039 — falso positivo `app.port_mismatch`

- **Caso**: `diagnostics.evaluate` sobre a fixture `event_rich` (5000 conexões
  TCP, todas para a porta de servidor 9000, sem nenhuma anomalia injetada nos
  casos `event_pct=0` e parcialmente anômalas em `event_pct=50`).
- **Esperado**: `output.findings == expected_findings` (0 para THR-038, 2500
  para THR-039 — exatamente o número de conexões com o evento injetado).
- **Obtido**: 1 e 2501 — sempre **uma unidade a mais** que o esperado, em
  ambos os níveis de carga.
- **Causa raiz**: `traffic/dissect/engine.py:164-165` monta
  ```python
  ports = (Binding("tcp.port", stream.server[1]), Binding("tcp.port", stream.client[1]))
  ```
  e `registry.find()` (`traffic/dissect/registry.py:71-81`) devolve o primeiro
  dissector cuja porta bater, testando a porta do servidor e, se não achar
  nada, a porta do **cliente**. `traffic/dissect/http.py:182` registra a porta
  3128 (proxy HTTP/Squid, por convenção) como porta HTTP. Das 5000 conexões
  sintéticas, a conexão cuja porta efêmera de cliente calhou de ser 3128 foi
  identificada como HTTP por essa via; como o conteúdo (`client(b"a")`, 1 byte)
  não é HTTP, todas as mensagens saem como `unrecognized` e
  `traffic/dissect/engine.py:192-194` classifica a conversa como
  `"port_mismatch"`. `traffic/diagnostics.py:391-393` então registra o achado
  `app.port_mismatch`, com a evidência fixa em `"server_port": stream.server[1]`
  (`traffic/diagnostics.py:393`) — que mostra a porta 9000, mascarando o fato de
  que quem decidiu o protocolo foi a porta do **cliente** (3128), não a do
  servidor.
- **Reprodução mínima**:
  ```python
  from experiments.fixtures import event_rows, write_pcap
  from traffic.analysis import analyze_capture
  from traffic.diagnostics import Diagnostics
  from traffic.pcap import read_capture

  write_pcap("capture.pcap", event_rows(5000, 0))   # 0% de eventos: captura limpa
  packets = read_capture("capture.pcap").packets
  result = analyze_capture(packets)
  diagnostics = Diagnostics()
  for stream in result.streams:
      diagnostics.stream(stream, result.applications[stream.stream_id])
  findings = diagnostics.findings()
  assert len(findings) == 0            # falha: len(findings) == 1
  assert findings[0].rule.id == "app.port_mismatch"
  assert findings[0].evidence["server_port"] == 9000     # porta real do fluxo
  # a porta que de fato casou foi a efêmera do cliente, 3128 (squid/http)
  ```

## 3. THR-029 — falso negativo na correlação DNS (mDNS/LLMNR)

- **Caso**: `analyze.capture` sobre `dns_exchanges` (5000 transações DNS
  unicast via UDP, porta de servidor 53 fixa, porta de cliente
  `1024 + índice`).
- **Esperado**: `output.dns_transactions == 5000`.
- **Obtido**: 4998 — faltam exatamente as transações de índice **4329** e
  **4331**.
- **Causa raiz**: `traffic/transactions.py:14` define
  `_MULTICAST_PORTS = frozenset({5353, 5355})` (portas de mDNS e LLMNR, que não
  seguem o par consulta/resposta unicast). `traffic/transactions.py:85`:
  ```python
  if "id" not in fields or {source[1], target[1]} & _MULTICAST_PORTS:
      return []
  ```
  testa as portas de **origem e destino** da mensagem, não só a porta que
  definiria o serviço. Como a porta de cliente da transação de índice 4329 é
  `1024 + 4329 = 5353` e a de 4331 é `1024 + 4331 = 5355`, essas duas consultas
  DNS perfeitamente unicast (porta de servidor 53 nas duas pontas do request/
  response) são descartadas por coincidirem, do lado do cliente, com as portas
  reservadas de mDNS/LLMNR.
- **Reprodução mínima**:
  ```python
  from experiments.fixtures import dns_rows, write_pcap
  from traffic.analysis import analyze_capture
  from traffic.pcap import read_capture

  write_pcap("capture.pcap", dns_rows(5000, 2, "udp"))
  packets = read_capture("capture.pcap").packets
  result = analyze_capture(packets)
  assert len(result.dns) == 5000        # falha: 4998
  found = {t.ident for t in result.dns}
  assert 4329 not in found and 4331 not in found   # descartados: porta efêmera 5353/5355
  ```

## 4. Por que isto importa além do benchmark

Os dois pontos compartilham o mesmo defeito conceitual: tratar a porta efêmera
do lado que iniciou a conexão como se pudesse indicar o protocolo/serviço. Em
tráfego real isso produz:

- falsos positivos de `app.port_mismatch` sempre que um cliente, por acaso,
  recebe do SO uma porta efêmera igual a uma porta registrada em qualquer
  dissector (80, 3128, 8000, 8080, ...);
- perda silenciosa de transações DNS unicast legítimas sempre que a porta
  efêmera do cliente cair em 5353 ou 5355 — sem aviso, sem contagem de
  descarte, sem rastro no relatório.

Isso não depende de carga sintética: em ambiente real, qualquer host que
recicle portas efêmeras o bastante (ou que simplesmente tenha um SO que
aloque portas nessas faixas) passa pelas mesmas condições.

## 5. Correção recomendada (a aplicar em seguida, nesta mesma sessão)

1. `traffic/dissect/engine.py::identify()`: construir `ports` só com
   `Binding("tcp.port"/"udp.port", stream.server[1])` — a porta do cliente não
   deveria nunca entrar na tabela de portas conhecidas por convenção.
2. `traffic/diagnostics.py`: manter a evidência de `app.port_mismatch` como
   está (já usa `stream.server[1]` corretamente) — o problema é só a decisão
   de qual dissector usar, não o relato.
3. `traffic/transactions.py::DnsTracker.feed()`: verificar a exclusão de
   mDNS/LLMNR só contra a porta que de fato é a porta de serviço da mensagem
   (53 vs 5353/5355 como porta de **destino** da consulta / porta de
   **origem** da resposta), não contra qualquer uma das duas pontas.

Após a correção, os três casos (THR-038, THR-039, THR-029) devem voltar a
`PASSED` sem qualquer alteração no gabarito dos casos de teste — a mudança é
inteiramente em código de produção do NEXUS.

## 6. Registro de decisão

Por pedido explícito do usuário (sessão de 2026-12-31), este achado foi
documentado primeiro, preservando a evidência de que a campanha `func1`
encontrou um bug real de falso positivo/negativo na identificação de
protocolo por porta, antes de qualquer correção ser aplicada. A correção foi
aplicada em seguida e os resultados pós-correção foram registrados
separadamente (campanha `func1_fix_validation`), sem sobrescrever os
resultados brutos originais de `func1` que documentam a falha.

## 7. Correção aplicada e validação

Aplicada exatamente como descrito na seção 5:

- `traffic/dissect/engine.py::identify()`: a chamada final trocou
  `self.registry.find(ports)` (servidor + cliente) por
  `self.registry.find((Binding("tcp.port", stream.server[1]),))` (só
  servidor). O `decode_as` explícito (`forced`) continua considerando as duas
  portas, por ser uma decisão manual do operador, não uma convenção
  automática.
- `traffic/transactions.py::DnsTracker.feed()`: a checagem de mDNS/LLMNR
  passou a olhar só a porta de quem responde (`source[1]` quando
  `fields["response"]`, senão `target[1]`), em vez de `{source[1], target[1]}`.

Validação:

- Suíte completa do NEXUS (`python3 -m unittest discover -s tests -t .`):
  **761 testes, OK** (1 ignorado, pré-existente — referência scikit-learn
  ausente), sem nenhuma regressão.
- Reprodução mínima das três seções acima: todas as asserções passam com o
  código corrigido (antes, cada uma falhava exatamente como descrito).
- Campanha dedicada `func1_fix_validation`, reexecutando os 10 casos que
  tinham `FAILED`/`ERROR` em `func1` (3 pelo bug do NEXUS aqui documentado, 7
  por defeitos do harness de testes corrigidos à parte): **10/10 PASSED**.
