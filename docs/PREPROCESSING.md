# Preprocessing Engine

Transformação e escalonamento determinísticos de métricas de tráfego. Usa
somente a biblioteca padrão, é opcional (nada em `traffic` depende dele) e **não
faz aprendizado de máquina, inferência nem detecção de anomalias**.

## 1. Conceitos

| Termo | O que significa aqui |
|---|---|
| Pré-processamento | Todo o caminho do registro bruto ao valor pronto para uso: validar, selecionar, transformar, escalonar |
| Transformação | Função aplicada valor a valor que muda a **forma** da distribuição e não depende de outros dados (`log1p`) |
| Escalonamento | Mudança linear de posição e unidade com parâmetros tirados de um conjunto de referência (os três scalers) |
| Padronização | Escalonamento que leva a média a 0 e o desvio padrão a 1 (`standard`) |
| Normalização | Escalonamento para um intervalo fixo (`minmax`). O termo tem outros usos (norma de vetor, formas normais) que **não** são implementados |
| Extração de características | Criar métricas a partir de dados brutos (os adaptadores calculam, por exemplo, `bytes_per_second`); não é escalonamento |

## 2. Arquitetura

```
traffic (captura, remontagem, análise)          JSON Lines do operador
        │ FlowStats, PcapPacket                          │
        ▼                                                ▼
preprocessing/records.py  ── registros de métricas (sem payload)
        ▼
preprocessing/pipeline.py ── schema.py (o que pode ser transformado)
        │                 ── validation.py (números finitos)
        ├── transforms.py  Log1p
        ├── scalers.py     StandardScaler, RobustScaler, MinMaxScaler
        ├── statistics.py  Welford, quantis exatos
        └── base.py        contrato Transformer e registro
        ▼
preprocessing/serialization.py ── parâmetros em JSON estrito
CLI/commands/preprocess.py      ── `traffic preprocess`
```

A dependência é de mão única: `preprocessing` importa `traffic`, nunca o
contrário. Um algoritmo novo é uma subclasse de `Transformer` passada a
`register`; pipeline, persistência e listagem não mudam.

## 3. Algoritmos

Todos trabalham com `float` de 64 bits. NaN, infinito, textos, booleanos e
inteiros que não cabem exatamente em `float` são recusados. Resultado que
estoura o alcance de `float` é erro, nunca `inf`.

### 3.1 Log1p

`x' = ln(1 + x)`, inversa `x = expm1(x')`, calculados com `math.log1p` e
`math.expm1` (precisos perto de zero).

- Domínio aceito: `x >= 0`. A função matemática existe para `x > -1`, mas as
  métricas de destino não são negativas.
- Ida e volta: erro relativo até `1e-12` (testado de 0 a 1e300).
- A inversa aceita resíduos de `-1e-9` a 0, produzidos pelo arredondamento da
  inversa de um scaler, e os devolve como 0.

**Apropriado** para contagens, volumes, durações e taxas com cauda longa.
**Não apropriado** para portas, IPs, identificadores, flags, códigos,
categorias e instantes; o schema impede esses casos. Também é pouco útil em
métricas concentradas numa faixa estreita.

### 3.2 StandardScaler

`z = (x - μ) / σ`, inversa `x = z·σ + μ`. Média e soma dos quadrados são
acumuladas pelo método de Welford, em memória constante.

- **Convenção:** por padrão a variância é **populacional** (divide por `n`),
  porque o conjunto de ajuste é a própria referência. A opção `"ddof": 1` usa a
  **amostral** (divide por `n-1`, exige dois valores).
- **Variância zero:** com todos os valores iguais, o divisor é 1 e
  `constant: true`. Se os valores diferem mas a variância some por precisão
  (magnitudes como 1e-200), o ajuste falha.
- O estado persistido (`count`, `mean`, `m2`, `min`, `max`) permite continuar o
  ajuste depois de recarregar.

### 3.3 RobustScaler

`x' = (x - mediana) / (Q3 - Q1)`, inversa `x = x'·IQR + mediana`.

- **Quantis:** interpolação linear, tipo 7 de Hyndman e Fan, posição
  `(n-1)·p`. Coincide com o padrão do NumPy e com
  `statistics.quantiles(method="inclusive")`.
- **IQR zero:** o divisor é 1 e `constant: true`. Acontece também sem dados
  constantes, quando mais de 75% dos valores são iguais (retransmissões quase
  sempre zero): a saída fica apenas centrada.
- **Extremos são preservados.** Um valor distante continua distante; nada é
  removido, limitado ou classificado como anomalia.
- **Memória:** quantis exatos exigem todo o conjunto de referência (8 bytes por
  valor e uma cópia temporária para ordenar). O limite é `max_samples`
  (padrão 1.000.000 por campo); ao excedê-lo o ajuste **falha**, sem amostragem.
- Recarregado de arquivo, transforma e inverte, mas não continua o ajuste.

### 3.4 MinMaxScaler

`x' = a + (x - min) / (max - min) · (b - a)`, com `feature_range: [a, b]`
(padrão `[0, 1]`, `a < b`).

- **Intervalo original constante:** o divisor é 1; o valor de ajuste vira `a`.
- **Fora de `[min, max]`** (`out_of_range`):
  - `keep` (padrão): extrapola, sem perda, e marca `out_of_range`;
  - `clip`: limita a `[a, b]` e marca `clipped`. A inversa **não** recupera o
    valor, que continua em `original`;
  - `error`: recusa o valor.
- Um único extremo comprime todos os outros valores; prefira `robust` quando
  isso importar.

## 4. Schema

Cada campo tem um tipo: `continuous`, `discrete`, `categorical`, `identifier`,
`temporal`, `boolean` ou `structural`. **Só `continuous` e `discrete` aceitam
transformação**; qualquer outro, ou um nome inexistente, é recusado ao montar o
pipeline. Endereços, portas, protocolo, estado, flags e instantes passam
intactos em `original`.

| Schema | `--records` | Uma linha é | Campos transformáveis |
|---|---|---|---|
| `traffic.flow/1` | `flows` | um fluxo | duração, pacotes, bytes (total e por sentido), taxas, handshake, retransmissões, fora de ordem, resets |
| `traffic.packet/1` | `packets` | um pacote | `length`, `captured_length` |
| `traffic.host/1` | `hosts` | um endereço | conexões, pacotes, bytes, retransmissões, resets |
| `traffic.interval/1` | `intervals` | uma janela com tráfego | pacotes, bytes, tcp, udp, dns, http |

Um fluxo sem duração não tem taxa: `bytes_per_second` é `None`, não zero.

Para dados de outra origem (`--records jsonl`), declare o schema na própria
especificação. Os identificadores `traffic.*` são reservados.

## 5. Pipelines

```json
{
  "id": "fluxos",
  "version": 1,
  "schema": "traffic.flow/1",
  "on_invalid": "error",
  "groups": [
    {"fields": ["bytes_total", "packet_count", "duration_seconds"],
     "steps": [{"algorithm": "log1p"}, {"algorithm": "robust"}]},
    {"fields": ["retransmissions"],
     "steps": [{"algorithm": "log1p"},
               {"algorithm": "minmax", "options": {"feature_range": [0, 1]}}]}
  ]
}
```

- Os passos são aplicados na ordem escrita; cada campo tem parâmetros próprios e
  cada passo é ajustado sobre a saída dos anteriores.
- **Ausente** (`null` ou campo omitido): resultado `null`, aviso `missing`, fora
  do ajuste.
- **Inválido:** `on_invalid: "error"` (padrão) interrompe; `"null"` devolve
  `null` com o aviso `invalid`.
- Um campo sem nenhum valor no conjunto de referência faz o ajuste falhar.
- `traffic preprocess spec --records …` imprime um ponto de partida.

## 6. Processamento incremental e em lotes

| Algoritmo | Incremental exato | Memória do ajuste | Continua após recarregar |
|---|---|---|---|
| `log1p` | não há ajuste | nenhuma | — |
| `standard` | sim (Welford) | constante | sim |
| `minmax` | sim | constante | sim |
| `robust` | sim, guardando as amostras | O(n) | não |

- `Pipeline.partial_fit(registro)` + `finalize()` dá o mesmo resultado que
  `fit`, desde que haja **no máximo um passo com estado por campo**.
- Dois ou mais passos com estado em sequência exigem um passe por nível: `fit`
  recebe uma lista ou uma função que reabra a origem, e verifica que os dados
  não mudaram entre os passes.
- `transform` é um gerador: um registro por vez.
- **Origem dos registros:** `packets`, `intervals` e `jsonl` são lidos sob
  demanda (`intervals` acumula uma linha por janela). `flows` e `hosts` usam a
  análise existente, que **carrega a captura inteira em memória**.
- A saída da CLI em `stdout` é escrita à medida que é produzida: um erro no meio
  deixa saída parcial e código 2. Com `--output`, o arquivo só aparece completo.

## 7. Rastreabilidade e persistência

`transform` devolve, por registro, `original` (campos do schema), `transformed`
e `issues`; o dicionário de entrada não é modificado e campos não declarados não
são copiados.

A primeira linha da saída JSON Lines é o **manifesto**: pipeline, versão,
fingerprint, schema, arquivo de origem e seu SHA-256, data de processamento e os
algoritmos com versão e parâmetros. `Pipeline.trace(registro, campo)` mostra
cada passo de um valor, com entrada, saída e parâmetros.

O arquivo de parâmetros registra especificação, parâmetros, conjunto de
referência (nome, quantidade e SHA-256 dos valores), data e `fingerprint`
(SHA-256 de tudo que influencia o resultado). Contém estatísticas agregadas,
como mínimo, máximo e mediana, mas não registros.

**Segurança:** só JSON; sem `pickle` ou código; chaves desconhecidas ou
repetidas, NaN e versões diferentes são recusados; documentos até 4 MiB e linhas
até 1 MiB. O `fingerprint` detecta corrupção e edição acidental, mas **não
autentica** a origem. A saída contém os endereços e portas dos registros: trate-a
como a própria captura. O CSV é neutralizado contra fórmulas.

## 8. Uso

```bash
# Consultas
python3 main.py traffic preprocess algorithms
python3 main.py traffic preprocess schemas

# Especificação editável, ajuste, consulta e aplicação
python3 main.py traffic preprocess spec --records flows > spec.json
python3 main.py traffic preprocess fit referencia.pcap --spec spec.json --output params.json
python3 main.py traffic preprocess show params.json
python3 main.py traffic preprocess transform outra.pcap --pipeline params.json --output saida.jsonl
python3 main.py traffic preprocess transform outra.pcap --pipeline params.json --format csv

# Frequência de eventos por janela de 10 s
python3 main.py traffic preprocess fit a.pcap --records intervals --bucket-seconds 10 --output i.json
```

`--output` não sobrescreve sem `--overwrite` e nunca substitui um arquivo de
entrada. A inversa está disponível pela biblioteca, não pela CLI:

```python
from preprocessing import Pipeline, load_pipeline

pipeline = load_pipeline("params.json")
result = pipeline.transform_record({"bytes_total": 1500, "packet_count": 4,
                                    "duration_seconds": 0.2, "retransmissions": 0})
pipeline.inverse_record(result["transformed"])
```

## 9. Limitações

- Precisão de `float`: em dados com grande deslocamento e pouca dispersão (por
  exemplo ~1e9 com desvio ~0,3), o arredondamento da média faz a saída
  padronizada ter média da ordem de `1e-6`, não zero. Subtraia a origem antes,
  se isso importar.
- Welford depende da ordem de chegada no último dígito; mediana, quartis,
  mínimo e máximo não dependem.
- Parâmetros ajustados numa referência podem não representar outro tráfego;
  nada aqui detecta essa mudança.
- Não há fusão de ajustes paralelos, quantis aproximados, escalonamento de
  categorias nem tamanho de payload como campo próprio.
- Os filtros `--host`/`--filter` de `traffic` não se aplicam a `preprocess`.

## 10. Testes e benchmarks

```bash
python3 -m unittest tests.unit.test_preprocessing_math \
    tests.unit.test_preprocessing_pipeline tests.integration.test_preprocessing_traffic
python3 benchmarks/preprocessing_benchmark.py --output /tmp/preprocessing
python3 benchmarks/preprocessing_benchmark.py --distributions
```

A comparação com scikit-learn roda só se `numpy` e `scikit-learn` estiverem
instalados; `statistics` da biblioteca padrão é a referência sempre presente.
Resultados medidos: [`benchmarks/preprocessing_baseline.md`](benchmarks/preprocessing_baseline.md).
Efeito nos cenários de tráfego:
[`benchmarks/preprocessing_distributions.md`](benchmarks/preprocessing_distributions.md).
