# Efeito dos algoritmos nos cenários de tráfego

Gerado por `python3 benchmarks/preprocessing_benchmark.py --distributions`. Campo `bytes_total` por fluxo, salvo indicação. Descreve a distribuição; não mede utilidade para detecção ou ML.

| cenário | n | zeros | algoritmo | mínimo | mediana | máximo | assimetria |
|---|---:|---:|---|---:|---:|---:|---:|
| low_volume | 12 | 0 | original | 598 | 631 | 670 | 0.26 |
| low_volume | 12 | 0 | log1p | 6.395 | 6.449 | 6.509 | 0.20 |
| low_volume | 12 | 0 | log1p+standard | -1.754 | -0.03508 | 1.884 | 0.20 |
| low_volume | 12 | 0 | log1p+robust | -1.157 | 0 | 1.292 | 0.20 |
| low_volume | 12 | 0 | log1p+minmax | 0 | 0.4724 | 1 | 0.20 |
| high_volume | 12 | 0 | original | 3.22e+04 | 4.502e+04 | 5.784e+04 | -0.07 |
| high_volume | 12 | 0 | log1p | 10.38 | 10.71 | 10.97 | -0.23 |
| high_volume | 12 | 0 | log1p+standard | -1.745 | 0.01485 | 1.364 | -0.23 |
| high_volume | 12 | 0 | log1p+robust | -0.9973 | 0 | 0.7641 | -0.23 |
| high_volume | 12 | 0 | log1p+minmax | 0 | 0.5662 | 1 | -0.23 |
| bursts | 6 | 0 | original | 3.977e+04 | 3.977e+04 | 3.977e+04 | — |
| bursts | 6 | 0 | log1p | 10.59 | 10.59 | 10.59 | — |
| bursts | 6 | 0 | log1p+standard | 0 | 0 | 0 | — |
| bursts | 6 | 0 | log1p+robust | 0 | 0 | 0 | — |
| bursts | 6 | 0 | log1p+minmax | 0 | 0 | 0 | — |
| long_connections | 10 | 0 | original | 2072 | 2072 | 2072 | — |
| long_connections | 10 | 0 | log1p | 7.637 | 7.637 | 7.637 | — |
| long_connections | 10 | 0 | log1p+standard | 0 | 0 | 0 | — |
| long_connections | 10 | 0 | log1p+robust | 0 | 0 | 0 | — |
| long_connections | 10 | 0 | log1p+minmax | 0 | 0 | 0 | — |
| short_connections | 20 | 0 | original | 840 | 840 | 840 | — |
| short_connections | 20 | 0 | log1p | 6.735 | 6.735 | 6.735 | — |
| short_connections | 20 | 0 | log1p+standard | 0 | 0 | 0 | — |
| short_connections | 20 | 0 | log1p+robust | 0 | 0 | 0 | — |
| short_connections | 20 | 0 | log1p+minmax | 0 | 0 | 0 | — |
| asymmetric | 25 | 0 | original | 2668 | 2668 | 9.796e+04 | 3.77 |
| asymmetric | 25 | 0 | log1p | 7.889 | 7.889 | 11.49 | 1.76 |
| asymmetric | 25 | 0 | log1p+standard | -0.6556 | -0.6556 | 3.213 | 1.76 |
| asymmetric | 25 | 0 | log1p+robust | 0 | 0 | 4.454 | 1.76 |
| asymmetric | 25 | 0 | log1p+minmax | 0 | 0 | 1 | 1.76 |
| legitimate_outliers | 20 | 0 | original | 1148 | 1148 | 6.037e+05 | 4.13 |
| legitimate_outliers | 20 | 0 | log1p | 7.047 | 7.047 | 13.31 | 4.13 |
| legitimate_outliers | 20 | 0 | log1p+standard | -0.2294 | -0.2294 | 4.359 | 4.13 |
| legitimate_outliers | 20 | 0 | log1p+robust | 0 | 0 | 6.264 | 4.13 |
| legitimate_outliers | 20 | 0 | log1p+minmax | 0 | 0 | 1 | 4.13 |
| constant_values | 10 | 0 | original | 2356 | 2356 | 2356 | — |
| constant_values | 10 | 0 | log1p | 7.765 | 7.765 | 7.765 | — |
| constant_values | 10 | 0 | log1p+standard | 0 | 0 | 0 | — |
| constant_values | 10 | 0 | log1p+robust | 0 | 0 | 0 | — |
| constant_values | 10 | 0 | log1p+minmax | 0 | 0 | 0 | — |
| many_zeros | 18 | 0 | original | 1456 | 1456 | 2072 | 2.47 |
| many_zeros | 18 | 0 | log1p | 7.284 | 7.284 | 7.637 | 2.47 |
| many_zeros | 18 | 0 | log1p+standard | -0.3536 | -0.3536 | 2.828 | 2.47 |
| many_zeros | 18 | 0 | log1p+robust | 0 | 0 | 0.3526 | 2.47 |
| many_zeros | 18 | 0 | log1p+minmax | 0 | 0 | 1 | 2.47 |
| many_zeros (retransmissões) | 18 | 16 | original | 0 | 0 | 2 | 2.47 |
| many_zeros (retransmissões) | 18 | 16 | log1p | 0 | 0 | 1.099 | 2.47 |
| many_zeros (retransmissões) | 18 | 16 | log1p+standard | -0.3536 | -0.3536 | 2.828 | 2.47 |
| many_zeros (retransmissões) | 18 | 16 | log1p+robust | 0 | 0 | 1.099 | 2.47 |
| many_zeros (retransmissões) | 18 | 16 | log1p+minmax | 0 | 0 | 1 | 2.47 |
