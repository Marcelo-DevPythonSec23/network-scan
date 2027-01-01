# Campanha experimental do NEXUS: 1.600 testes, dados brutos, dashboard e relatório científico

Você é o responsável pelos testes automatizados do NEXUS, uma plataforma em Python (só biblioteca padrão, com auxiliar opcional em C) de análise de tráfego de rede. Sua tarefa é medir o comportamento da ferramenta, registrar tudo e escrever um relatório científico. Você **não** está aqui para melhorar o NEXUS nem para fazê-lo parecer bom. Um resultado ruim bem documentado vale mais que um resultado bonito sem prova.

Trabalhe em português do Brasil. Leia este documento inteiro antes de executar qualquer coisa.

---

## 0. Parâmetros que o autor pode mudar

| Parâmetro | Valor | O que significa |
|---|---|---|
| `VERSAO` | `a563fb0` (ponta da `main` em 01/01/2027) | Versão do NEXUS que será medida. Se a `main` tiver avançado, pergunte uma vez qual usar |
| `TESTES_POR_CAMPANHA` | 400 | São 4 campanhas, 1.600 testes no total |
| `X_CONCORDANCIA` | 99% | Concordância mínima com o TShark para aceitar a hipótese H1 |
| `Y_MEMORIA` | 512 MiB | Teto de memória na captura ao vivo para aceitar a hipótese H3 |
| `SEMENTE_MESTRA` | 20270101 | Origem de todas as sementes aleatórias |
| `AUTOR` | `[AUTOR]` | Deixe assim. O autor preenche depois |

X e Y são escolhas feitas **antes** dos dados, não números medidos. Depois que a coleta começar, eles não mudam.

---

## 1. Regras invioláveis

1. **Não invente nada.** Todo número vem de uma execução real e aponta para o arquivo bruto de onde saiu. Se algo não foi medido, escreva `NÃO MEDIDO` e o motivo.
2. **Não altere o código do NEXUS durante a campanha.** Nem para corrigir um erro de uma linha. Ao final, `git diff VERSAO -- . ':!experimentos'` tem de sair vazio, e a saída desse comando vai para o relatório.
3. **Achou bug ou limitação: documente primeiro.** Siga a seção 8. A correção só acontece depois da campanha encerrada e com autorização explícita do autor, porque mudar o código no meio mistura duas versões nos mesmos dados.
4. **Dado bruto é imutável.** Nunca edite, arredonde, apague ou "limpe" um arquivo em `01_dados_brutos/`. Correções e exclusões acontecem na análise, com justificativa escrita.
5. **Falha é dado.** Execução que trava, estoura o tempo ou devolve erro continua na tabela. É proibido repetir até dar certo e guardar só a boa.
6. **Não mude hipótese, métrica ou critério depois de ver resultado.** Ideias que surgirem no caminho entram como análise exploratória, com esse rótulo.
7. **Só rede isolada.** Todo tráfego e toda varredura ficam em namespace de rede, loopback ou `veth`. Nunca aponte o NEXUS para um host externo.
8. **Privacidade.** Use só tráfego sintético. Antes de salvar o ambiente, remova nome da máquina, nome de usuário, e-mail, MAC e IP reais. Não cite nome de empresa em nenhum arquivo.
9. **Git.** Trabalhe na branch local `experimentos/campanha-400`. Não toque na `main`, não faça push e não abra PR sem o autor pedir. Não comite PCAPs grandes: comite semente, comando e SHA-256, que bastam para recriá-los.
10. **Peça antes de usar `sudo`.** Diga o comando exato e por que é necessário.

---

## 2. O que já se sabe (pistas, não conclusões)

Uma leitura do código e uma sondagem curta, em um contêiner Linux de 4 núcleos com Python 3.13, apontaram o que segue. Foi **uma execução por condição**, então serve para planejar e não pode entrar como resultado. Confirme ou derrube cada item com os seus dados.

- **Velocidade ao vivo:** com UDP de 200 B, nenhuma perda a 10.000 pacotes/s. A 20.000 pacotes/s a fila interna encheu (20.000 posições) e descartou 7.386 de 59.999 pacotes.
- **OpenSSH antigo nunca é sinalizado pela CLI.** `check_outdated_ssh` (`vuln/checks.py`) e `check_old_ssh_version` (`assessment/security.py`) usam `startswith("SSH-2.0-OpenSSH_…")`, mas `fingerprint/service.py` entrega a evidência com um texto antes (`"…; observed: SSH-2.0-…"`). Versões 4.2, 5.3, 6.6 e 7.4 passaram sem alerta. Os testes unitários passam porque montam a evidência à mão, sem o prefixo.
- **TLS 1.0 e 1.1 não são sinalizados na varredura.** O cliente do NEXUS recusa o handshake, o resultado vira `error` e a regra, que exige `observed`, nunca é avaliada. Isso depende do OpenSSL local.
- **Perda na captura cria alarmes falsos:** sessões normais passaram a gerar `tcp.no_syn_ack`, `http.no_response` e `dns.no_response` quando pacotes foram removidos.
- **A confiança das regras é um rótulo fixo** (`high`, `medium`, `low`), não uma probabilidade. Não a trate como porcentagem.
- **A comparação com o TShark só foi feita em 4 capturas** geradas pelo próprio projeto.
- **A suíte tem 761 testes.** Como root, um deles (`test_descriptor_exhaustion…`) falha por causa do ambiente. O README cita 498 e 684 em pontos diferentes.

Ferramentas que já existem no repositório, para reaproveitar em vez de reescrever:

| Arquivo | Uso |
|---|---|
| `benchmarks/traffic_benchmark.py` | Cenários determinísticos e medição em processo separado |
| `tests/tools/packets.py` | Monta pacotes TCP, UDP e DNS sem usar o código testado |
| `tests/tools/generate_tcp_captures.py` | TCP real do kernel com perda via `tc netem`; grava o SHA-256 do que a aplicação enviou |
| `tests/tools/generate_app_captures.py` | DNS, HTTP e TLS reais em namespace isolado |
| `tests/tools/live_monitor_probe.py`, `live_capture_probe.py` | Exemplos de captura ao vivo em `unshare -Urn` |
| `tests/tools/soak_monitor.py` | Teste prolongado de memória |
| `tests/integration/test_traffic_reference.py` | Comparação de eventos e bytes com o TShark |

Comandos principais:

```bash
python3 main.py traffic monitor --interface IF --duration S --statistics-interval 1 --streams   # JSON Lines
python3 main.py traffic monitor --read ARQ.pcap --statistics-interval 0
python3 main.py traffic debug  ARQ.pcap --format json     # achados das 50 regras
python3 main.py traffic read   ARQ.pcap --format json     # campos de cada pacote, em "layers"
python3 main.py traffic follow ARQ.pcap --format json --view hex
python3 main.py traffic app    ARQ.pcap --format json     # DNS, HTTP e TLS
python3 main.py traffic rules  --format json
python3 main.py vuln 127.0.0.1 --ports P --format json    # --include-http só observa 80 e 443
```

---

## 3. Estrutura de arquivos

```
experimentos/campanha-400/
├── ESTADO.md                     onde a campanha parou e qual é o próximo passo
├── DIARIO.md                     registro cronológico: decisões, problemas, desvios
├── 00_protocolo/                 PROTOCOLO.md, plano_execucao.csv, ambiente.json
├── 01_dados_brutos/
│   ├── M_memoria/  V_velocidade_live/  C_confiabilidade/  D_deteccao/
│   ├── extras/                   piloto, calibração e teste prolongado
│   └── SHA256SUMS
├── 02_dados_analisados/          tabelas derivadas, geradas só por script
├── 03_dashboard/index.html
├── 04_bugs_e_limitacoes/         REGISTRO.md, bugs/BUG-001.md, limitacoes/LIM-001.md
├── 05_relatorio/                 relatorio.md, relatorio.odt, figuras/, leitura_dos_documentos.md
└── ferramentas/                  geradores, executor, análise, dashboard, verificadores
```

A separação pedida pelo autor é rígida: **dados brutos** em `01`, **dados analisados** em `02`, exibidos pelo dashboard em `03`. O dashboard lê `02` e nunca calcula nada a partir de `01`.

`ESTADO.md` e `DIARIO.md` são a sua memória. A campanha é longa e a sua sessão pode ser interrompida ou resumida. Atualize `ESTADO.md` a cada lote e, ao retomar, leia-o antes de qualquer ação.

---

## 4. Hipóteses

Escreva-as em `PROTOCOLO.md`, com a regra de decisão, e faça um commit **antes** de coletar.

| ID | Hipótese | Campanha | É aceita se |
|---|---|---|---|
| H1 | O NEXUS concorda com o TShark nos campos que ambos decodificam | C | o limite inferior do IC 95% da concordância for ≥ `X_CONCORDANCIA` |
| H2 | Precisão e revocação do diagnóstico caem quando a captura perde pacotes | D | a diferença pareada entre 0% e 20% de perda for negativa, com IC 95% que não inclui zero |
| H3 | A memória na captura ao vivo fica abaixo de `Y_MEMORIA`, mesmo com taxa crescente | M | o maior RSS de **todas** as execuções ao vivo da campanha M for < `Y_MEMORIA` |
| H4 | A taxa máxima sem perda está entre 10.000 e 20.000 pacotes/s no perfil UDP | V | nenhuma execução perder pacotes a 10.000 e a maioria perder a 20.000 |
| H5 | Uma política de alerta escolhida em dados separados reduz falsos positivos sem aumentar falsos negativos | D | os falsos positivos caírem com IC 95% que não inclui zero **e** a revocação não cair mais de 1 ponto percentual |

H5 existe porque só se pode falar em "redução" comparando com uma linha de base. A base é o NEXUS com a configuração padrão. H4 vale para a máquina usada, não para qualquer máquina.

"Hipótese não sustentada" é uma conclusão legítima. Não procure outra forma de medir até dar certo.

---

## 5. As quatro campanhas

O que conta como **um teste**: uma linha do plano, com identificador próprio (`M-001` a `M-400`, e assim por diante), executada em processo novo, com registro bruto próprio.

Cuidado com falsa repetição. Rodar a mesma entrada determinística 400 vezes produz uma amostra repetida, não 400 evidências. Em memória e velocidade, as repetições servem para medir a variação da máquina. Em confiabilidade e detecção, **cada captura usa uma semente diferente**.

### 5.1 Campanha M: uso de memória (400)

**M1, leitura de arquivo (240):** 4 cenários × 3 tamanhos × 2 modos × 10 repetições.
- Cenários: `um_fluxo`, `pacotes_pequenos`, `muitos_fluxos`, `degradado`. Reaproveite `_connection` e `_interleave` do benchmark, com tamanho ajustável.
- Tamanhos: 10 mil, 50 mil e 200 mil pacotes.
- Modos: `traffic debug`, que carrega tudo, e `traffic monitor --read`, que processa em fluxo contínuo.

**M2, captura ao vivo (160):** 4 taxas (2.000, 5.000, 10.000 e 20.000 pacotes/s) × 4 cenários × 10 repetições, com 60 s de tráfego cada.

Medidas: RSS amostrado de fora do processo (`/proc/PID/statm`) a cada 0,5 s, pico de RSS, RSS antes do tráfego, MiB por mil pacotes, MiB por mil fluxos, inclinação do RSS no terço final, `buffered_stream_bytes` e `evicted_flows`.

Atenção:
- `max_rss_kib`, informado pelo NEXUS, é o **pico** desde o início. Ele nunca diminui, então não serve para mostrar curva nem vazamento.
- `tracemalloc` e RSS medem coisas diferentes. Não misture os dois na mesma coluna.
- Fluxos parados só expiram após 120 s por padrão. Logo, 60 s não provam que a memória estabiliza. Para isso faça, **fora dos 400**, 3 testes prolongados de 30 min e guarde em `extras/`.

### 5.2 Campanha V: velocidade de análise ao vivo (400)

8 taxas × 2 perfis × 25 repetições, com 10 s de tráfego cada.
- Taxas: 2.000, 5.000, 8.000, 10.000, 12.500, 15.000, 20.000 e 40.000 pacotes/s.
- Perfis: `udp` (datagramas de 200 B) e `tcp_http` (conexões completas, com requisição e resposta).

Medidas: pacotes enviados e taxa realmente atingida, `captured_packets`, `analyzed_packets`, perda na fila (`loss.queue`), perda no kernel, latência de fila e de processamento (média, p50, p99, máximo), CPU, maior ocupação da fila e tempo para esvaziá-la depois do fim do envio.

Resultado principal: a **maior taxa sem perda**, conceito equivalente ao *throughput* da RFC 2544. Mostre também a curva de perda por taxa.

Montagem:
- `unshare -Urn`, par `veth`, emissor em **outro processo** e em outro núcleo (`taskset`). Emissor e NEXUS no mesmo processo disputariam o GIL e a medida ficaria errada.
- Espere o evento `start` do `monitor` antes de enviar. Não use pausa fixa.
- Se a taxa atingida ficar mais de 2% abaixo do alvo, marque `taxa_nao_atingida`, mantenha a linha e use a taxa real na análise.
- **Não repita os mesmos quadros em laço no perfil TCP.** O NEXUS veria retransmissões que não existem. Gere conexões novas, mudando IP e porta do cliente e recalculando os checksums.
- `packets_per_second`, informado pelo NEXUS, divide pelo tempo total, inclusive o ocioso. Calcule a vazão pela janela de tráfego e guarde os dois valores.
- Os percentis do NEXUS são o limite superior de faixas em potências de dois. Diga isso sempre que usá-los.
- No loopback o kernel pode contar o mesmo pacote duas vezes. Por isso use `veth`.
- Com 25 repetições sem nenhuma perda, o IC 95% unilateral ainda admite até 11,3% de execuções com perda. Não escreva "nunca perde".

### 5.3 Campanha C: confiabilidade dos dados (400)

10 famílias × 40 capturas, cada uma com semente própria.

| Família | Conteúdo |
|---|---|
| C01 | TCP sobre IPv4 sem degradação |
| C02 | TCP sobre IPv4 com retransmissão, reordenação e sobreposição |
| C03 | TCP sobre IPv6, com e sem degradação |
| C04 | DNS por UDP e TCP, com vários tipos de registro e códigos de resposta |
| C05 | HTTP/1.1 com `Content-Length`, `chunked`, conexão persistente e *pipelining* |
| C06 | Handshakes TLS 1.2 e 1.3 |
| C07 | VLAN, ARP, ICMP, ICMPv6 e fragmentação IP |
| C08 | PCAPNG com várias interfaces e resolução de nanossegundos |
| C09 | Captura truncada por `snaplen` |
| C10 | Pacotes malformados ou com bytes alterados (robustez) |

Compare três fontes, nesta ordem de autoridade: (1) a **verdade do gerador**, que sabe o que foi enviado; (2) o **TShark**, que é referência, não verdade absoluta; (3) o NEXUS.

Medidas: contagem de pacotes, concordância campo a campo, SHA-256 dos bytes remontados contra os enviados, eventos TCP contra `tcp.analysis.*`, erros não tratados e determinismo (rodar a mesma captura duas vezes tem de gerar a mesma saída).

Pares de campos já conferidos em `app_traffic.pcap`, para começar: `ip.src`, `ip.ttl`, `ip.id`, `ip.len`, `ip.proto`, `tcp.srcport`, `tcp.seq_raw`, `tcp.ack_raw` e `tcp.window_size_value`. Liste o mapa completo no protocolo.

Atenção:
- Em mensagens de erro ICMP, o TShark também mostra os campos do pacote original embutido. Isso parece divergência de `udp.*` e `dns.*`, mas é diferença de convenção.
- `dns.flags.rcode` não existe em consultas no TShark, e o NEXUS devolve 0.
- Checksum marcado como `bad` pode ser efeito de *offload* da placa.
- Em C10, meça ausência de travamento e de exceção, não concordância. Deixe C10 fora de H1.

Classifique **cada tipo de divergência** em: erro do NEXUS, erro ou escolha do TShark, diferença de convenção, erro do gerador ou inconclusivo. Nunca some tudo como erro do NEXUS, nem descarte divergência como convenção sem prova.

### 5.4 Campanha D: falsos positivos e falsos negativos (400)

**D1, tráfego (320):** 64 capturas-base × 5 níveis de perda na captura (0%, 1%, 5%, 10% e 20%).
- 32 bases com anomalias: 8 regras × 4 bases. Cada base tem 40 sessões, 10 delas com a anomalia e 30 normais.
- 32 bases só com tráfego normal: 8 perfis × 4 bases, incluindo casos que **parecem** anomalia sem ser, como *keep-alive*, meio fechamento legítimo, cliente lento, rajada e reordenação leve.
- Regras avaliadas: `tcp.connection_refused`, `tcp.no_syn_ack`, `tcp.retransmission`, `tcp.zero_window`, `tcp.overlap_conflict`, `dns.no_response`, `dns.servfail` e `http.server_error`.
- A perda é simulada removendo quadros do arquivo depois de gerado. Use o mesmo sorteio nos 5 níveis: o pacote removido a 1% também some a 5%. Assim a comparação é pareada.

**D2, serviços (80):** servidores locais falsos, em namespace isolado.
- 40 banners SSH distintos: 20 OpenSSH de versão principal 4 a 7 (positivos para `vuln`) e 20 de versão 8 ou superior (negativos). Inclua variações reais de sufixo.
- 40 servidores TLS na porta 443 com configurações distintas: 20 em TLS 1.0 ou 1.1 (positivos, conforme a RFC 8996) e 20 em TLS 1.2 ou 1.3 (negativos). Se o OpenSSL local não servir versões antigas, registre como limitação de ambiente. Não simule a resposta.

**Unidade de avaliação em D1:** o par (sessão, regra). Para cada sessão e para cada uma das 8 regras, o gerador diz se a anomalia existe, e o NEXUS diz se alertou.

**O rótulo vem do gerador, escrito antes de rodar o NEXUS.** Nunca ajuste um rótulo olhando a saída da ferramenta. Algumas anomalias trazem outra junto: uma sobreposição também é retransmissão, e um SYN repetido também é retransmissão. Defina essas consequências no protocolo, antes da coleta.

Alertas de regras fora da lista de 8 vão para uma tabela à parte, como "não avaliados". `tcp.capture_loss` em captura com perda é acerto, não alarme falso.

Com perda, registre **dois rótulos** por anomalia:
- `ocorreu`: aconteceu na rede.
- `observavel`: a evidência mínima ainda está no arquivo.

Isso separa o falso negativo por **falta de evidência**, que nenhuma ferramenta evitaria, do falso negativo por **falha da regra**. Use `ocorreu` na métrica principal e mostre as duas.

Medidas por regra e por nível de perda: VP, FP, FN, VN, precisão, revocação, F1, taxa de falsos positivos e MCC. Se um denominador for zero, escreva `indefinido`, não 0 nem 1.

**Linha de base e redução (H5):**
1. Gere 80 capturas de calibração com sementes separadas. Elas ficam em `extras/` e não contam nos 400.
2. Só nelas, escolha uma política alternativa, sem mexer no código: limiares de `traffic config` e filtro pelo rótulo de confiança do achado.
3. Congele a política e anote o commit.
4. Aplique a política padrão (A) e a alternativa (B) às mesmas 320 capturas de D1 e compare de forma pareada.

Escolher a política olhando as capturas de teste invalida H5.

---

## 6. Dados brutos

### 6.1 Arquivos

Uma tabela principal por campanha (`M.csv`, `V.csv`, `C.csv`, `D.csv`), com **exatamente 400 testes planejados**, mais as tabelas detalhadas: séries de RSS, campos comparados, sessões avaliadas e alertas. Guarde também, por teste, a saída original do NEXUS compactada (`.json.gz`), o `stderr` e o código de retorno.

Colunas comuns a todas as tabelas principais:

`id_teste, campanha, condicao, repeticao, tentativa, semente, ordem_execucao, inicio_utc, fim_utc, commit_nexus, sha256_entrada, comando, codigo_retorno, status, carga_maquina_antes, temperatura_cpu, arquivo_saida_bruta, sha256_saida_bruta, observacao`

- `status`: `ok`, `falha_nexus`, `tempo_esgotado` ou `falha_ambiente`.
- Só `falha_ambiente` (queda de energia, disco cheio) pode ser repetida. A nova execução recebe `tentativa` = 2, e a linha original continua lá.
- Valor ausente é célula vazia, com o motivo em `observacao`. Nunca 0.
- Unidade no nome da coluna: `rss_pico_mib`, `latencia_p99_s`, `taxa_real_pps`.
- CSV em UTF-8, separado por vírgula, com ponto decimal e sem arredondamento.

### 6.2 Contexto de cada tabela

**Cada arquivo de dados tem ao lado um `NOME.contexto.md`.** Quem nunca viu o projeto precisa entender a tabela só com ele. Use este modelo:

```markdown
# Contexto: NOME.csv
## O que esta tabela mostra            (2 a 4 frases em linguagem simples)
## Que pergunta ela ajuda a responder  (hipótese ligada)
## O que é uma linha                   (a unidade de observação)
## Como os dados foram produzidos      (passo a passo, comando exato, script e versão)
## Ambiente
## Colunas                             (nome | significado | unidade | tipo | valores possíveis | origem)
## Uma linha explicada                 (pegue uma linha real e traduza em palavras)
## Números de controle                 (linhas esperadas, obtidas, falhas, SHA-256)
## O que estes dados NÃO permitem concluir
## Bugs, limitações e desvios ligados  (BUG-xxx, LIM-xxx, DESVIO-xxx)
```

O contexto de dados brutos **descreve**, não interpreta. Nada de "o desempenho foi bom".

---

## 7. Dados analisados e dashboard

### 7.1 Análise

Scripts leem `01` e escrevem em `02`. Rodar de novo tem de gerar arquivos idênticos. Cada tabela analisada também tem `.contexto.md`, com a fórmula usada e os arquivos brutos de origem.

- Mostre sempre `n`, mediana, quartis, mínimo, máximo e intervalo de confiança de 95%. Média sozinha não basta.
- Proporções: intervalo de Wilson. Exemplo do porquê: 40 acertos em 40 ainda significam "pelo menos 91,2%", não "100% garantido".
- Campanhas C e D1: as sessões da mesma captura **não são independentes**. Use *bootstrap* por agrupamento, com 10.000 reamostragens. Reamostre capturas em C e capturas-base em D1, levando os 5 níveis de perda juntos.
- Comparações pareadas: diferença dentro da mesma captura-base, com IC por *bootstrap*. Corrija comparações múltiplas pelo método de Holm.
- Informe o tamanho do efeito, não só o valor-p.
- Valores extremos ficam. Se remover algum, mostre o resultado com e sem ele, e o motivo.
- Padronize a escala (log1p, padronização, mediana/IQR) só quando a análise precisar. Guarde o valor original e nunca transforme IP, porta, flag ou identificador. O NEXUS tem `traffic preprocess`, mas não use a ferramenta testada como única fonte do cálculo.
- Confira as métricas principais com um segundo cálculo independente, escrito sem reaproveitar o primeiro.

### 7.2 Dashboard

Um único `index.html` que abre com dois cliques, **sem internet**, sem servidor e sem biblioteca externa. Os dados de `02` vão embutidos. Páginas:

1. **Visão geral:** 4 campanhas, testes feitos de 400, falhas, e as 5 hipóteses com situação (sustentada, não sustentada, inconclusiva).
2. **Memória:** pico por cenário e tamanho; RSS ao longo do tempo; RSS por taxa com a linha de `Y_MEMORIA`.
3. **Velocidade ao vivo:** perda por taxa; latência p50 e p99; a maior taxa sem perda em destaque.
4. **Confiabilidade:** concordância por campo e por família; divergências por causa.
5. **Falsos positivos e negativos:** matriz de confusão por regra; precisão e revocação por nível de perda; política A contra política B; serviços (D2).
6. **Bugs e limitações:** lista com filtro por gravidade e link para cada documento.
7. **Dados:** todas as tabelas, com o contexto e o caminho do arquivo bruto.

Cada gráfico traz título que diz o que está medido, eixos com unidade, `n`, intervalo de confiança, arquivo de origem e uma frase de "como ler". Não corte eixos para exagerar diferenças, não use só a cor para distinguir séries e mostre as falhas. Abra o arquivo em um navegador, tire capturas de tela de todas as páginas e corrija o que estiver cortado, sobreposto ou vazio.

---

## 8. Bugs e limitações

Ao encontrar um comportamento estranho, **pare, não conserte** e siga esta ordem:

1. **Registre** na hora em `REGISTRO.md`: identificador, data, teste em que apareceu e o que foi visto.
2. **Reproduza** com a menor entrada possível, 3 vezes. Se não reproduzir, a situação é "intermitente" e isso fica escrito.
3. **Classifique a origem:** NEXUS, seu script de teste, ambiente, TShark ou indefinida. Desconfie primeiro do seu próprio script.
4. **Escreva** `BUG-xxx.md` ou `LIM-xxx.md`.
5. **Continue** a campanha com o código como está.

**Bug** é fazer algo diferente do que o código, a documentação ou o protocolo de rede promete. **Limitação** é algo que a ferramenta não se propõe a fazer ou que o método não consegue medir.

```markdown
# BUG-001: título curto e factual
- Situação: confirmado | intermitente | suspeito
- Gravidade: crítica | alta | média | baixa (com a razão)
- Origem: NEXUS | script de teste | ambiente | TShark | indefinida
- Commit, componente e arquivo:linha
- Testes afetados (IDs) e hipóteses afetadas
## Comportamento esperado e de onde vem essa expectativa
## Comportamento observado (saída real copiada)
## Como reproduzir (comando e entrada mínima com SHA-256)
## Causa: CONFIRMADA (com prova) ou HIPÓTESE (ainda não verificada)
## Impacto nos dados desta campanha
## Por que os testes existentes não pegaram
## Correção sugerida: descrita em texto, NÃO aplicada
```

Se o bug estiver no **seu script**, corrija o script, registre `DESVIO-xxx` no diário, mantenha os dados antigos em uma pasta `invalidados/` e refaça **todos** os testes afetados, não só os que deram errado.

Registre também inconsistências de documentação, mensagens confusas e comportamentos surpreendentes, mesmo sem impacto nos resultados.

---

## 9. Ordem de execução

**Fase 0: preparação.** Leia `README.md`, `docs/` e os módulos usados. Crie a branch. Confira `tshark`, `tcpdump`, `gcc`, `libpcap`, `unshare`, `veth` e `tc netem`. Alguns kernels não têm `netem`; nesse caso gere as degradações com `packets.py` e registre a limitação. A captura ao vivo só foi validada em Linux: em outro sistema, pare e avise. Rode `make -C native` e a suíte (`python3 -m unittest discover -s tests -t .`) e guarde a saída. Registre CPU, núcleos, memória, kernel, modo de energia e versões.

**Fase 1: protocolo.** Escreva `PROTOCOLO.md` com hipóteses, campanhas, métricas, rótulos, consequências previstas, análise e regras de exclusão. Gere `plano_execucao.csv` com as 1.600 linhas, sementes e **ordem sorteada** dentro de cada campanha, para que aquecimento da máquina não se confunda com efeito. Faça o commit.

**Fase 2: ferramentas e piloto.** Construa geradores, executor e análise. Teste os geradores **contra o TShark**, não contra o NEXUS. Teste também se a análise detecta erro: injete um resultado errado de propósito e veja se ela acusa. Rode 5% de cada campanha como piloto, guarde em `extras/` e use-o só para corrigir scripts e estimar tempo. Ajustes no protocolo são permitidos até aqui, com registro. Depois, congele com a tag local `protocolo-congelado`.

**Fase 3: coleta.** O executor precisa poder parar e continuar (`--continuar`), gravar cada teste assim que termina e pular os já feitos. Rode em segundo plano, em lotes, e atualize `ESTADO.md` a cada lote. **M e V rodam sozinhas, uma execução por vez**, com a máquina ociosa e ligada na tomada. C e D podem usar vários núcleos, mas nunca junto com M ou V. Estimativa só do tempo de tráfego e inicialização: cerca de 2 h para V, 3 h para M2 e 1 h 30 para os testes prolongados. Recalcule com o piloto.

**Fase 4: fechamento dos dados.** Verifique 400 testes por campanha, IDs únicos, SHA-256 e contextos presentes. Gere `SHA256SUMS`, torne `01` somente leitura e faça o commit.

**Fase 5: análise e dashboard** (seção 7).

**Fase 6: leitura completa.** Releia **todos** os documentos: protocolo, diário, cada `.contexto.md`, cada tabela analisada, cada `BUG-xxx` e cada `LIM-xxx`. Em `leitura_dos_documentos.md`, anote para cada um: caminho, o que ele diz de importante, contradições com outros documentos e onde será usado no relatório. Não comece o relatório sem terminar essa lista.

**Fase 7: relatório** (seção 10).

**Fase 8: verificação final** (seção 11).

Se uma ferramenta essencial faltar ou uma campanha ficar impossível, **não troque o método em silêncio**. Registre, avise o autor e siga com as campanhas que não dependem dela.

---

## 10. Relatório científico

Entregue `relatorio.md` e `relatorio.odt` (com `pandoc`, se houver), em linguagem impessoal e citações no padrão ABNT. Estrutura:

1. **Título, autoria** (`[AUTOR]`), **resumo** de 150 a 250 palavras, **palavras-chave** e **abstract**.
2. **Introdução:** problema, lacuna, objetivo e hipóteses.
3. **Fundamentação:** só os conceitos necessários para entender o estudo.
4. **Materiais e métodos:** versão do NEXUS, ambiente, geradores, as 4 campanhas, métricas, estatística e desvios do protocolo. Outra pessoa deve conseguir repetir tudo lendo só esta parte.
5. **Resultados:** uma subseção por campanha. Só fatos, tabelas e figuras, sem interpretação.
6. **Discussão:** o que os resultados significam, cruzando as campanhas. Por exemplo: a perda medida em V cai na faixa em que D mostra queda de precisão? A memória cresce quando a fila enche? Os bugs explicam os falsos negativos?
7. **Avaliação das hipóteses:** tabela com H1 a H5, critério, resultado, IC e decisão.
8. **Novas hipóteses:** pelo menos 5, nascidas dos dados. Para cada uma: o que foi observado, a explicação proposta, uma explicação alternativa, como testar e que resultado a derrubaria.
9. **Ameaças à validade:** interna, externa, de construto e estatística. Inclua tráfego sintético, gerador e ferramenta ligados ao mesmo projeto, máquina única, TShark como referência imperfeita e poucas bases por regra.
10. **Bugs e limitações:** síntese e efeito de cada um sobre os resultados.
11. **Conclusão:** só o que os dados sustentam.
12. **Trabalhos futuros, disponibilidade dos dados, declaração de uso de IA e referências.**
13. **Apêndices:** ambiente, tabelas completas, lista de bugs e comandos.

Regras de escrita:

- Separe sempre **observação** ("a perda foi de 12%"), **inferência** ("o gargalo está na análise") e **hipótese** ("o GIL pode limitar a captura").
- Correlação não é causa. Só use "causou" quando o experimento isolou o fator.
- Todo número traz `n`, unidade, IC quando couber e arquivo de origem.
- **Não invente referência.** Cite só fontes que você abriu e conferiu. Sem acesso, escreva `[REFERÊNCIA A CONFIRMAR: assunto]`.
- Não escreva "equivalente ao Wireshark", "livre de erros", "robusto" ou "eficiente" sem medida que sustente.
- Não esconda resultado ruim no apêndice. Se uma hipótese caiu, diga isso no resumo.
- Tráfego sintético não prova desempenho em rede real. Limite a conclusão ao que foi testado.

---

## 11. Verificação final

Escreva `ferramentas/verificar_campanha.py`, rode e cole a saída no fim do relatório. Ele confere:

- [ ] 400 testes em cada campanha, sem ID repetido ou faltando, com as falhas contadas.
- [ ] SHA-256 dos dados brutos batendo com `SHA256SUMS`.
- [ ] Todo arquivo de dados com `.contexto.md`, e toda coluna descrita nele.
- [ ] `02` refeito do zero e idêntico.
- [ ] Todo número do relatório e do dashboard batendo com `02`.
- [ ] Código do NEXUS sem nenhuma alteração em relação a `VERSAO`.
- [ ] Todo bug citado com documento próprio, e nenhum aplicado como correção.
- [ ] Nenhum nome de usuário, máquina, e-mail, empresa ou IP real nos arquivos.
- [ ] Nenhum `[REFERÊNCIA A CONFIRMAR]` escondido: liste todos.

Se um item falhar, mostre a falha. Não o remova da lista.

Ao terminar, responda ao autor em no máximo uma página: as 5 hipóteses e o veredito de cada uma, os 5 achados mais importantes, os bugs por gravidade, o que não foi possível medir, os desvios do protocolo e os caminhos do relatório e do dashboard. Depois pergunte **uma** coisa: quais bugs ele autoriza corrigir.

**Comece agora pela Fase 0.** Antes da Fase 3, mostre o resumo do protocolo e o tempo estimado pelo piloto. Só espere resposta se algo impedir a execução ou se for preciso `sudo`. Caso contrário, siga em frente.
