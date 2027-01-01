# Reprodutibilidade

## O que reproduz exatamente

Os geradores de fixture são determinísticos (semente fixa, `experiments.cases.SEED
= 20261231`); duas execuções do mesmo caso, no mesmo código, produzem a mesma
entrada sintética (conferível por `fixture_sha256` em `metadata.json`) e o
mesmo resultado de corretude (`output.*`, `diagnostic.*`). **Tempo e memória
não reproduzem exatamente** entre máquinas ou entre execuções na mesma
máquina sob carga diferente — são medidas, não recalculadas.

## Passo a passo para reproduzir uma campanha

1. Confira o commit: `git log -1 --format='%H %D'` deve bater com
   `git_commit`/`git_branch` em qualquer `metadata.json` da campanha que você
   quer reproduzir. `git_dirty_files` lista o que estava não commitado
   naquele momento — se a lista não for vazia, reproduzir exatamente exige
   reaplicar esse mesmo estado (os arquivos listados, não o diff completo,
   que não é gravado por padrão; `git_diff_sha256` só permite *conferir* que
   o diff não mudou, não reconstruí-lo).
2. Confira a versão do Python: `python3 --version` deve bater com o campo
   `python` do metadata.
3. Instale as dependências de análise, se for usar `experiments.analysis` ou
   o dashboard (não são dependência do NEXUS):
   ```
   uv venv experiments/.venv
   uv pip install --python experiments/.venv/bin/python -r experiments/requirements-analysis.lock
   ```
4. Gere o catálogo e confirme que bate com o lock:
   ```
   python3 -m experiments.build_catalog
   ```
   Isso falha se qualquer caso mudou desde que o lock foi gravado
   (`experiments/manifests/catalog.lock.json`).
5. Rode a campanha com um ID **novo** (nunca reutilize o ID de uma campanha
   existente para uma reexecução do zero — o runner se recusa a sobrescrever
   um manifesto):
   ```
   python3 -m experiments.runner run --all --campaign minha-reproducao
   ```
6. Para retomar uma campanha interrompida (mesmo ID, casos que faltam):
   ```
   python3 -m experiments.runner run --all --campaign minha-reproducao --resume
   ```
7. Processe e compare:
   ```
   python3 -m experiments.analysis.analyze --campaign minha-reproducao --report
   diff experiments/results/reports/func1/technical_report.md \
        experiments/results/reports/minha-reproducao/technical_report.md
   ```

## O que fica registrado em cada execução (`metadata.json`)

Commit e branch do NEXUS, lista de arquivos não commitados (`git status
--porcelain`), versão do Python e do framework experimental (com hash do
próprio código do framework, `framework_sha256` — detecta mudança no runner,
não só no NEXUS), hash da definição do caso (`case_sha256`) e da entrada
gerada (`fixture_sha256`), semente, argumentos de linha de comando, versões
de toda dependência instalada (`dependencies`), modelo e contagem de CPU,
RAM total/disponível, espaço em disco livre, carga média do sistema no
início da execução, e — para casos ao vivo — a interface de rede usada.

Campos que o ambiente não permite coletar ficam `null`, nunca um valor
inventado ou zero (ver `docs/DATA_DICTIONARY.md`).

## O que NÃO é controlado

- Outros processos rodando na mesma máquina (`load_average` é registrado,
  não eliminado — ver `background_load_note`).
- Frequência de CPU dinâmica (`cpu_governor` é registrado; não é fixado).
- Ordem de execução dentro de uma campanha é sorteada a partir da semente do
  manifesto da campanha (`experiments/plan.py`), não da ordem de definição
  dos casos — reproduzível dentro da mesma campanha (mesmo manifesto), não
  necessariamente igual entre campanhas com seeds diferentes.

## Hashes de rastreabilidade

| Hash | O que cobre |
|---|---|
| `case_sha256` | a definição do caso (params, aceitação, etc.) — mudar qualquer coisa no caso muda este hash, e `--resume` recusa rodar se detectar isso |
| `fixture_sha256` | os bytes da entrada gerada para aquela execução |
| `config_sha256` | a configuração usada, quando aplicável |
| `framework_sha256` | o código de `experiments/` que executou (não o NEXUS) |
| `git_diff_sha256` | o diff não commitado no momento da execução (só para conferência — `e3b0c4...` é o hash de string vazia, ou seja, árvore limpa) |
