# Benchmark do módulo traffic

Gerado por `benchmarks/traffic_benchmark.py`; os dados brutos, com todas as repetições, estão no JSON de mesmo nome.

## Ambiente

- **date**: 2026-12-30
- **python**: 3.12.3
- **implementation**: CPython
- **system**: Linux 7.0.0-56-generic x86_64
- **cpu**: Intel(R) Core(TM) i5-2400S CPU @ 2.50GHz
- **logical_cpus**: 4
- **load_average**: [1.49169921875, 1.20361328125, 0.923828125]
- **libpcap**: libpcap version 1.10.4 (with TPACKET_V3)
- **tshark**: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
- **compiler**: cc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0
- **git_commit**: 5dedfdddd1e69435a12323337bf8e39ee330da0b
- **git_dirty**: True
- **repetições**: 7 por medição, após aquecimento

## Cenários

| Cenário | Descrição | Pacotes | MB | SHA-256 |
|---|---|---:|---:|---|
| small | 1 fluxo, pacotes de 1448 B | 1056 | 1.1 | `cd899a71118b46ee…` |
| medium | 1 fluxo, pacotes de 1448 B | 19506 | 20.2 | `ff022235cd3006ca…` |
| large | 1 fluxo, pacotes de 1448 B | 195006 | 201.9 | `0df0205b19c357b6…` |
| small_packets | 40 fluxos, payload de 16 B | 60240 | 4.9 | `ba87968e04f50fcc…` |
| many_flows | 8000 conexões curtas | 72000 | 8.2 | `87545b82cb7a24df…` |
| degraded | 50 fluxos com reenvio e reordenação | 47562 | 34.9 | `f41a2a1bc27427eb…` |
| mixed | TCP, UDP, ARP e VLAN | 61200 | 24.1 | `7aa7bc9722e01c03…` |

## small

| Operação | Mediana (ms) | CV | µs/pacote | Pacotes/s | MB/s | CPU | Memória (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Leitura do arquivo (Python) | 6.13 | 10.6% | 5.809 | 172,146 | 177 | 100% | 1.4 |
| Extração TCP: Python puro | 7.77 | 10.6% | 7.359 | 135,880 | 140 | 100% | 0.0 |
| Extração TCP: híbrido em lote | 4.14 | 7.7% | 3.924 | 254,825 | 262 | 100% | 1.5 |
| Cabeçalho TCP: C, uma chamada ctypes por pacote | 11.80 | 5.4% | 11.175 | 89,484 | 92 | 100% | 0.0 |
| Cabeçalho TCP: somente C | 0.06 | 34.6% | 0.055 | 18,231,730 | 18,776 | 114% | 0.0 |
| Reassembly: Python puro | 20.63 | 5.5% | 19.534 | 51,194 | 53 | 100% | 1.5 |
| Reassembly: híbrido | 14.86 | 4.8% | 14.073 | 71,060 | 73 | 100% | 1.6 |
| Fluxos (Python) | 24.22 | 6.1% | 22.934 | 43,604 | 45 | 100% | 0.1 |
| Filtro tcp+porta: Python | 51.48 | 1.4% | 48.746 | 20,514 | 21 | 100% | 0.0 |
| Filtro tcp+porta: BPF/libpcap | 2.40 | 8.2% | 2.270 | 440,449 | 454 | 101% | 0.0 |
| Processo completo: traffic follow | 282.31 | 4.9% | 267.338 | 3,741 | 4 | 100% | 29.9 |
| Processo completo: tshark (tcp.analysis) | 274.53 | 6.1% | 259.974 | 3,847 | 4 | 100% | 144.7 |

## medium

| Operação | Mediana (ms) | CV | µs/pacote | Pacotes/s | MB/s | CPU | Memória (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Leitura do arquivo (Python) | 125.49 | 4.0% | 6.434 | 155,436 | 161 | 100% | 25.7 |
| Extração TCP: Python puro | 147.04 | 2.9% | 7.538 | 132,656 | 137 | 100% | 0.0 |
| Extração TCP: híbrido em lote | 70.96 | 10.4% | 3.638 | 274,882 | 285 | 100% | 3.6 |
| Cabeçalho TCP: C, uma chamada ctypes por pacote | 217.95 | 1.0% | 11.173 | 89,498 | 93 | 100% | 0.0 |
| Cabeçalho TCP: somente C | 1.39 | 29.6% | 0.071 | 14,007,899 | 14,499 | 101% | 0.0 |
| Reassembly: Python puro | 423.88 | 1.9% | 21.731 | 46,018 | 48 | 100% | 27.7 |
| Reassembly: híbrido | 329.36 | 2.5% | 16.885 | 59,224 | 61 | 100% | 26.7 |
| Fluxos (Python) | 432.57 | 7.6% | 22.176 | 45,093 | 47 | 100% | 2.2 |
| Filtro tcp+porta: Python | 935.05 | 1.7% | 47.936 | 20,861 | 22 | 100% | 0.3 |
| Filtro tcp+porta: BPF/libpcap | 45.14 | 3.5% | 2.314 | 432,077 | 447 | 100% | 0.2 |
| Processo completo: traffic follow | 856.61 | 8.9% | 43.915 | 22,771 | 24 | 100% | 80.6 |
| Processo completo: tshark (tcp.analysis) | 1409.59 | 13.9% | 72.265 | 13,838 | 14 | 93% | 153.5 |

## large

| Operação | Mediana (ms) | CV | µs/pacote | Pacotes/s | MB/s | CPU | Memória (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Leitura do arquivo (Python) | 1520.14 | 21.8% | 7.795 | 128,281 | 133 | 86% | 257.0 |
| Extração TCP: Python puro | 1473.35 | 4.7% | 7.555 | 132,355 | 137 | 100% | 0.0 |
| Extração TCP: híbrido em lote | 712.04 | 1.8% | 3.651 | 273,869 | 284 | 100% | 3.6 |
| Cabeçalho TCP: C, uma chamada ctypes por pacote | 2161.86 | 2.9% | 11.086 | 90,203 | 93 | 100% | 0.0 |
| Cabeçalho TCP: somente C | 19.99 | 22.2% | 0.102 | 9,756,752 | 10,101 | 100% | 0.0 |
| Reassembly: Python puro | 4987.25 | 0.6% | 25.575 | 39,101 | 40 | 100% | 277.1 |
| Reassembly: híbrido | 4006.91 | 0.6% | 20.548 | 48,667 | 50 | 100% | 264.8 |
| Fluxos (Python) | 4368.63 | 2.2% | 22.403 | 44,638 | 46 | 100% | 20.4 |
| Filtro tcp+porta: Python | 9417.47 | 0.1% | 48.293 | 20,707 | 21 | 100% | 3.1 |
| Filtro tcp+porta: BPF/libpcap | 492.52 | 1.1% | 2.526 | 395,933 | 410 | 100% | 1.6 |
| Processo completo: traffic follow | 6250.98 | 1.0% | 32.055 | 31,196 | 32 | 100% | 564.9 |
| Processo completo: tshark (tcp.analysis) | 10402.82 | 1.8% | 53.346 | 18,745 | 19 | 100% | 227.8 |

## small_packets

| Operação | Mediana (ms) | CV | µs/pacote | Pacotes/s | MB/s | CPU | Memória (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Leitura do arquivo (Python) | 256.73 | 4.7% | 4.262 | 234,642 | 19 | 100% | 22.4 |
| Extração TCP: Python puro | 391.49 | 0.6% | 6.499 | 153,875 | 12 | 100% | 0.0 |
| Extração TCP: híbrido em lote | 145.63 | 2.2% | 2.418 | 413,640 | 33 | 100% | 1.6 |
| Cabeçalho TCP: C, uma chamada ctypes por pacote | 631.08 | 0.6% | 10.476 | 95,455 | 8 | 100% | 0.0 |
| Cabeçalho TCP: somente C | 1.65 | 16.1% | 0.027 | 36,437,938 | 2,938 | 102% | 0.0 |
| Reassembly: Python puro | 1364.78 | 0.8% | 22.656 | 44,139 | 4 | 100% | 30.4 |
| Reassembly: híbrido | 1059.56 | 2.0% | 17.589 | 56,854 | 5 | 100% | 26.8 |
| Fluxos (Python) | 1248.59 | 0.4% | 20.727 | 48,246 | 4 | 100% | 5.4 |
| Filtro tcp+porta: Python | 1725.93 | 0.2% | 28.651 | 34,903 | 3 | 100% | 0.7 |
| Filtro tcp+porta: BPF/libpcap | 127.57 | 1.9% | 2.118 | 472,217 | 38 | 100% | 0.2 |
| Processo completo: traffic follow | 1680.66 | 1.4% | 27.899 | 35,843 | 3 | 100% | 80.4 |
| Processo completo: tshark (tcp.analysis) | 4412.61 | 1.5% | 73.250 | 13,652 | 1 | 100% | 168.7 |

## many_flows

| Operação | Mediana (ms) | CV | µs/pacote | Pacotes/s | MB/s | CPU | Memória (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Leitura do arquivo (Python) | 320.58 | 1.9% | 4.452 | 224,596 | 26 | 100% | 29.1 |
| Extração TCP: Python puro | 470.42 | 1.2% | 6.534 | 153,053 | 18 | 100% | 0.0 |
| Extração TCP: híbrido em lote | 180.72 | 3.0% | 2.510 | 398,401 | 46 | 100% | 1.8 |
| Cabeçalho TCP: C, uma chamada ctypes por pacote | 819.16 | 0.5% | 11.377 | 87,895 | 10 | 100% | 0.0 |
| Cabeçalho TCP: somente C | 3.13 | 20.4% | 0.043 | 23,021,053 | 2,635 | 101% | 0.0 |
| Reassembly: Python puro | 2226.49 | 1.5% | 30.923 | 32,338 | 4 | 100% | 59.6 |
| Reassembly: híbrido | 1869.10 | 0.6% | 25.960 | 38,521 | 4 | 100% | 57.5 |
| Fluxos (Python) | 1744.01 | 1.9% | 24.222 | 41,284 | 5 | 100% | 23.8 |
| Filtro tcp+porta: Python | 1892.34 | 0.5% | 26.283 | 38,048 | 4 | 100% | 0.8 |
| Filtro tcp+porta: BPF/libpcap | 145.81 | 1.4% | 2.025 | 493,790 | 57 | 100% | 0.3 |
| Processo completo: traffic follow | 2957.75 | 7.2% | 41.080 | 24,343 | 3 | 100% | 120.2 |
| Processo completo: tshark (tcp.analysis) | 4041.27 | 1.2% | 56.129 | 17,816 | 2 | 100% | 181.2 |

## degraded

| Operação | Mediana (ms) | CV | µs/pacote | Pacotes/s | MB/s | CPU | Memória (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Leitura do arquivo (Python) | 269.59 | 3.9% | 5.668 | 176,421 | 129 | 100% | 49.0 |
| Extração TCP: Python puro | 345.65 | 1.7% | 7.267 | 137,603 | 101 | 100% | 0.0 |
| Extração TCP: híbrido em lote | 154.93 | 5.8% | 3.258 | 306,982 | 225 | 100% | 3.1 |
| Cabeçalho TCP: C, uma chamada ctypes por pacote | 516.70 | 0.8% | 10.864 | 92,049 | 68 | 100% | 0.0 |
| Cabeçalho TCP: somente C | 4.22 | 32.4% | 0.089 | 11,276,749 | 8,273 | 101% | 0.0 |
| Reassembly: Python puro | 1306.39 | 3.6% | 27.467 | 36,407 | 27 | 100% | 53.7 |
| Reassembly: híbrido | 993.88 | 7.7% | 20.896 | 47,855 | 35 | 100% | 50.9 |
| Fluxos (Python) | 1052.16 | 1.3% | 22.122 | 45,204 | 33 | 100% | 5.6 |
| Filtro tcp+porta: Python | 1775.61 | 1.3% | 37.332 | 26,786 | 20 | 100% | 0.6 |
| Filtro tcp+porta: BPF/libpcap | 102.16 | 2.7% | 2.148 | 465,542 | 342 | 100% | 0.2 |
| Processo completo: traffic follow | 1597.31 | 2.5% | 33.584 | 29,776 | 22 | 100% | 131.2 |
| Processo completo: tshark (tcp.analysis) | 2916.95 | 1.9% | 61.329 | 16,305 | 12 | 100% | 170.3 |

## mixed

| Operação | Mediana (ms) | CV | µs/pacote | Pacotes/s | MB/s | CPU | Memória (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Leitura do arquivo (Python) | 318.93 | 2.3% | 5.211 | 191,893 | 76 | 100% | 43.1 |
| Extração TCP: Python puro | 288.57 | 0.9% | 4.715 | 212,081 | 83 | 100% | 0.0 |
| Extração TCP: híbrido em lote | 169.45 | 4.1% | 2.769 | 361,167 | 142 | 100% | 2.0 |
| Cabeçalho TCP: C, uma chamada ctypes por pacote | 503.78 | 3.8% | 8.232 | 121,482 | 48 | 100% | 0.0 |
| Cabeçalho TCP: somente C | 3.48 | 30.2% | 0.057 | 17,601,689 | 6,928 | 100% | 0.0 |
| Reassembly: Python puro | 1007.92 | 3.7% | 16.469 | 60,719 | 24 | 100% | 29.2 |
| Reassembly: híbrido | 833.88 | 11.6% | 13.625 | 73,392 | 29 | 100% | 27.6 |
| Fluxos (Python) | 1286.39 | 7.0% | 21.019 | 47,575 | 19 | 100% | 20.2 |
| Filtro tcp+porta: Python | 1581.50 | 4.1% | 25.841 | 38,698 | 15 | 100% | 0.6 |
| Filtro tcp+porta: BPF/libpcap | 159.36 | 2.0% | 2.604 | 384,035 | 151 | 100% | 0.1 |
| Processo completo: traffic follow | 1385.40 | 3.5% | 22.637 | 44,175 | 17 | 100% | 101.5 |
| Processo completo: tshark (tcp.analysis) | 4122.57 | 4.8% | 67.362 | 14,845 | 6 | 100% | 174.3 |

## Ganhos relativos (razão das medianas)

Valores acima de 1 indicam que a segunda variante é mais rápida.

| Cenário | Extração: híbrido/Python | Extração: ctypes por pacote/Python | Reassembly: híbrido/Python | Filtro: BPF/Python |
|---|---:|---:|---:|---:|
| small | 1.88× | 0.66× | 1.39× | 21.47× |
| medium | 2.07× | 0.67× | 1.29× | 20.71× |
| large | 2.07× | 0.68× | 1.24× | 19.12× |
| small_packets | 2.69× | 0.62× | 1.29× | 13.53× |
| many_flows | 2.60× | 0.57× | 1.19× | 12.98× |
| degraded | 2.23× | 0.67× | 1.31× | 17.38× |
| mixed | 1.70× | 0.57× | 1.21× | 9.92× |

## Captura ao vivo (loopback em namespace isolado)

Emissor e capturador dividem o mesmo processo Python e o mesmo GIL: os números são um piso pessimista. Mediana das repetições; ‘perdidos’ mostra o pior caso. No loopback o kernel conta cada pacote na saída e na entrada, então o descarte pode superar os perdidos.

| Alvo (pps) | Payload (B) | Buffer | Enviado (pps) | Capturados | Perdidos (pior) | Descarte no kernel (pior) | Em ordem |
|---:|---:|---:|---:|---:|---:|---:|---|
| 5000 | 200 | padrão | 5,000 | 40,000/40000 | 0 | 0 | sim |
| 20000 | 200 | padrão | 20,000 | 40,000/40000 | 0 | 0 | sim |
| 50000 | 200 | padrão | 49,813 | 40,000/40000 | 0 | 0 | sim |
| máximo | 200 | padrão | 51,463 | 40,000/40000 | 0 | 0 | sim |
| máximo | 1400 | padrão | 41,906 | 40,000/40000 | 0 | 0 | sim |
| máximo | 1400 | 65536 | 42,253 | 38,183/40000 | 1835 | 3222 | sim |
| máximo | 1400 | 33554432 | 39,937 | 40,000/40000 | 0 | 0 | sim |

## Observações

- A operação “somente C” foi medida em uma segunda execução, na mesma máquina e com as mesmas capturas (hashes conferidos): na primeira, um erro do próprio benchmark fazia o C retornar sem processar os quadros. As demais medições são da execução original.

## Medições instáveis (CV > 10%)

- small/read: 10.6%
- small/parse_python: 10.6%
- medium/parse_hybrid: 10.4%
- medium/tshark: 13.9%
- large/read: 21.8%
- mixed/reassemble_hybrid: 11.6%
- small/parse_c: 34.6%
- medium/parse_c: 29.6%
- large/parse_c: 22.2%
- small_packets/parse_c: 16.1%
- many_flows/parse_c: 20.4%
- degraded/parse_c: 32.4%
- mixed/parse_c: 30.2%
