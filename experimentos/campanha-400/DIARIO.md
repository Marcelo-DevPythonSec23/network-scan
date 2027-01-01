# Diário da campanha

Registro cronológico: decisões, problemas, desvios. Mais recente por último.

## 2027-01-01 — Fase 0

- Lido README.md, seções de arquitetura e testes; `docs/TRAFFIC_ANALYSIS.md`.
- Ferramentas conferidas: tshark 4.2.2, tcpdump 4.99.4, gcc 13.3.0, make,
  libpcap 1.10.4, unshare (util-linux 2.39.3) — todas presentes.
  **pandoc ausente**: `relatorio.odt` não será gerado, só `relatorio.md`
  (limitação de ambiente, seção 8 do CLAUDE.md, não bloqueio).
- `unshare -Urn` testado sem privilégio elevado: funciona
  (`unprivileged_userns_clone=1`). Criação de par veth dentro do namespace
  confirmada. `tc qdisc add ... netem` funciona dentro do namespace mesmo
  sem conseguir `modprobe sch_netem` fora dele — o kernel autocarrega o
  módulo via o próprio `tc`. Sem necessidade de sudo para nada até agora.
- `make -C native`: sucesso.
- `python3 -m unittest discover -s tests -t .`: 761 testes, OK, 1 ignorado.
  Não-root (uid 1001); o teste de exaustão de descritores citado na seção 2
  do CLAUDE.md como falha sob root passou normalmente.
- Confirmado por leitura direta de código (não só copiado do CLAUDE.md):
  - Bug SSH: `fingerprint/service.py:283` monta evidência como
    `"{description}; observed: {preview}"`; `vuln/checks.py:94` e
    `assessment/security.py:273` testam `startswith("SSH-2.0-OpenSSH_...")`
    — nunca bate. Call sites (`vuln/checks.py:368-370`,
    `assessment/security.py:366-369`) não fazem nenhuma transformação.
  - Bug TLS: `vuln/checks.py:129` exige `state == "observed"`;
    `fingerprint/http.py:338` devolve `state="error"` em `ssl.SSLError`.
    Precisa confirmação empírica em D2 se o OpenSSL local recusa TLS
    1.0/1.1 (provável, mas não testado ainda).
- Ambiente registrado em `00_protocolo/ambiente.json`, com hostname e
  usuário do sistema operacional omitidos por regra de privacidade.
- **DESVIO DE VERSAO** (ver PROTOCOLO.md seção 6): `a563fb0` não existe em
  nenhuma branch. Perguntado ao autor; resposta: usar a ponta de
  `feature/preprocessing-engine` após commit de congelamento, por ser a
  única branch com todas as ferramentas da seção 2. Commit resultante:
  `ecb8f97b3fc8062458c927f278e4499a2f289880`. Branch da campanha criada:
  `experimentos/campanha-400`, a partir desse commit.
- Inconsistência de documentação pré-existente registrada (não corrigida):
  README.md cita 684 testes no badge, 498 testes na linha 44, 684 na linha
  1304; contagem real medida agora é 761.

## 2027-01-01 — Fase 1

- `PROTOCOLO.md` escrito: hipóteses H1–H5 com critério de aceitação e
  rejeição, as 4 campanhas detalhadas, mapa de campos de C, exclusões.
- `ferramentas/gerar_plano.py` escrito e rodado: gera
  `00_protocolo/plano_execucao.csv` com as 1.600 linhas, determinístico
  (hash SHA-256 idêntico em duas execuções), 400 por campanha, ordem de
  execução sorteada dentro de cada campanha com semente própria.

## 2027-01-01 — Fase 2 (em andamento)

- `ferramentas/comum.py`, `amostrador_rss.py` (amostragem externa via
  `/proc/PID/statm`, já que `max_rss_kib` do NEXUS nunca diminui),
  `gerador_m1.py` (reaproveita `_connection`/`_interleave` de
  `benchmarks/traffic_benchmark.py`, parametrizado por tamanho) e
  `executor_m1.py` escritos e testados com 5 execuções reais (não piloto
  oficial, só fumaça): tempos de 1,3 s a 26,4 s por teste, RSS de pico
  coerente com o tamanho (ex.: ~832 MB para 200 mil pacotes em `um_fluxo`
  com `traffic debug`, que carrega tudo). Tabela e saídas apagadas depois
  (eram só teste de fumaça, não dado da campanha).
- **Validação de infraestrutura para M2/V**: testado envio real via par
  veth dentro de `unshare -Urn` (sem sudo). Primeiro teste, sem dreno
  concorrente do lado receptor, mostrou perda artificial grande (60 mil
  enviados a 20 mil pps, só 8.739 recebidos) — mas era **efeito do método
  de teste** (buffer do socket de recepção estourando por falta de leitura
  durante o envio), não do veth em si. Com dreno em thread separada
  (exatamente como o `traffic monitor` real opera, com captura em thread
  própria), os 60.009 quadros chegaram corretamente a 20.000 pps sem perda.
  Confirma que o par veth é confiável para M2/V nas taxas do protocolo
  (até 40.000 pps), desde que o executor real também drene continuamente
  — o que o próprio NEXUS já faz.

### DESVIO-001: instantâneo de estatísticas tirado cedo demais (script de teste, não NEXUS)

- **Sintoma observado:** a 10.000 pps/10s, `received_by_filter` (contador do
  próprio libpcap) ficava ~4,5% abaixo de `enviados` (confirmado pelo
  emissor), com `dropped_by_kernel` e `dropped_by_interface` em **zero** —
  ou seja, uma perda sem explicação nos contadores do NEXUS.
- **Reprodução:** 3/3 execuções com a mesma condição reproduziram a lacuna
  de forma consistente (4332, 4462 e 4378 pacotes não contabilizados).
  `ip -s link show veth1` confirmou que a interface recebeu ~100.000
  quadros com **zero** descarte a esse nível — a lacuna não é perda física.
- **Hipóteses testadas e descartadas:**
  - Buffer do libpcap pequeno demais: testado `--buffer-size 33554432`
    (32 MiB); a lacuna não mudou (4394 pacotes, dentro do mesmo intervalo
    das rodadas sem o parâmetro). Descartada.
- **Causa real (confirmada):** o script de teste lia o ÚLTIMO evento
  `statistics` do monitor usando `--statistics-interval` igual à duração
  nominal do tráfego (`duracao`), mas o relógio desse intervalo começa a
  contar a partir do início da CAPTURA, não do início do envio — e há um
  atraso real (medido em ~0,33 s) entre o monitor emitir o evento `start` e
  o emissor (processo novo) de fato começar a mandar quadros. Ou seja, o
  instantâneo de estatísticas era tirado antes de o emissor terminar de
  enviar os últimos pacotes, subcontando o que ainda estava a caminho.
  Repetindo a mesma condição com `--statistics-interval` e `--duration`
  com folga suficiente (margem > atraso medido), a lacuna **desaparece por
  completo** (`perda_não_contabilizada` caiu para -12/-13, ruído
  desprezível, em duas rodadas).
- **Classificação:** origem = script de teste (meu), não NEXUS. Corrigido
  em `ferramentas/executor_m2.py` (folga de +5 s no `--statistics-interval`
  e +8 s no `--duration` em relação à duração nominal do tráfego).
- **Efeito colateral positivo:** com o timing corrigido, reconferi 20.000
  pps/30s e obtive um resultado limpo e totalmente contabilizado:
  600.000 enviados, 600.015 recebidos pelo filtro (libpcap),
  captured_packets=429.643, **dropped_by_kernel=170.372** — agora esse
  contador bate quase exatamente com a lacuna real
  (600.015 − 429.643 = 170.372). Ou seja: a 20.000 pps há perda real e
  substancial (~28%), e o NEXUS a contabiliza corretamente quando a
  medição em si está correta. Isso é evidência a favor de H4 (perda
  relevante perto de 20.000 pps), não uma falha de diagnóstico do NEXUS.
- Nenhum dado oficial da campanha foi afetado — este desvio foi pego
  durante a construção/teste das ferramentas da Fase 2, antes de qualquer
  coleta real de M2.


