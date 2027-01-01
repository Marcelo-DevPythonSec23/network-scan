# Limitações

## Da infraestrutura experimental

- **Sem repetição na campanha `func1`.** Cada caso rodou uma vez
  (`--repeat 1`, o padrão). Vazão e latência reportadas são uma única
  medida, não uma distribuição entre execuções independentes — trate como
  ordem de grandeza. Repetir com `--repeat 5` (ou mais) é recomendado antes
  de qualquer comparação de configuração que dependa de significância.
- **Máquina de desenvolvimento, não dedicada.** `load_average` em cada
  `metadata.json` mostra que a máquina não estava ociosa durante `func1`.
  Não compare os números de tempo/vazão desta campanha com um ambiente de
  datacenter sem rodar a campanha de novo lá.
- **Sem teste de significância estatística formal.** `experiments/analysis/comparisons.py`
  reporta diferença de mediana e delta de Cliff (tamanho de efeito
  não-paramétrico), não um p-valor. Calcular isso corretamente por métrica
  exigiria escolher o teste certo para cada distribuição, o que não foi
  feito.
- **Cobertura diagnóstica parcial.** 35 das 50 regras de diagnóstico têm
  caso dedicado (cenário positivo + controle negativo); as outras 15 não.
  Ver `experiments/README.md`.
- **Grupo D (tráfego ao vivo) só em loopback/interface isolada.** Nenhum
  caso testa uma interface de rede física compartilhada; a seção 14 do
  `CLAUDE.md` do projeto proíbe isso sem autorização explícita e
  infraestrutura dedicada.
- **Sobrecarga do próprio coletor não medida separadamente nesta campanha.**
  O experimento de "overhead de instrumentação" descrito na seção 6 do
  `CLAUDE.md` do projeto (comparar com e sem o coletor ligado) não foi
  implementado como um caso dedicado; o intervalo de amostragem (100 ms
  padrão) é configurável via `--interval-ms`, incluindo `0` para desligar o
  coletor, mas o efeito disso não foi quantificado aqui.

## Das métricas

- **`memory.python_peak_bytes` não é o mesmo que RSS.** `tracemalloc` só
  rastreia alocações feitas pelo alocador do CPython; buffers nativos (C,
  mmap, sockets) não entram. Nunca trate este número como "toda a memória
  usada".
- **Pico de RSS pode incluir picos de execuções anteriores** no mesmo
  processo, quando o reset via `/proc/self/clear_refs` falha por permissão
  (`memory.peak_reset: false` sinaliza isso).
- **Percentil por posto mais próximo, não por interpolação.** Comparar com
  uma ferramenta que usa outro método de percentil (interpolação linear,
  por exemplo) vai dar números ligeiramente diferentes por construção, não
  por erro.

## Da reprodução de tráfego

- Tráfego sintético, gerado por `experiments/fixtures.py`/`experiments/faults.py`,
  não captura de produção. Isso já expôs um bug real (ver
  `FINDING_PORT_BASED_PROTOCOL_ID.md`: porta efêmera coincidindo com porta
  conhecida), mas não há garantia de que a distribuição de portas/protocolos
  sintética representa tráfego real de qualquer rede específica.
- Os próprios geradores de fixture tinham bugs (contagem de ACKs duplicados,
  RTT de handshake) que produziram os casos DBG-008/DBG-010 como falsos
  positivos do framework, não do NEXUS — corrigidos e documentados em
  `FINDING_PORT_BASED_PROTOCOL_ID.md` seção 7. Isto é uma lembrança de que o
  harness de teste também precisa de auditoria, não só o sistema sob teste.

## Ambientes não suportados/não testados

- Python 3.11 e 3.13: não testados nesta campanha (só 3.12.3, conforme
  `metadata.json`); a suíte de produção do NEXUS já foi confirmada em 3.10 e
  3.12 (ver `docs/evolution/RELATORIO_PREPROCESSING_017.md`).
- Windows e macOS: não testados; os caminhos de `/proc/self/status` no
  coletor de memória são específicos de Linux e não têm alternativa
  implementada para outros sistemas.
- Ambiente de datacenter autorizado: não executado; a infraestrutura está
  pronta (configuração de interface explícita, sem scan de sub-rede
  automático), mas a campanha em si depende de autorização documentada (ver
  seção 14 do `CLAUDE.md` do projeto).

## Experimentos não executados

Nenhum. A campanha `func1` cobre os 400 casos (ver
`experiments/results/reports/func1/technical_report.md`:
100% de conclusão). Campanhas futuras com `--repeat` > 1 para
caracterização de desempenho com distribuição entre execuções ainda não
foram rodadas.
