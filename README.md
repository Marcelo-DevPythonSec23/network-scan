# Network Scanner

Ferramenta experimental em Python para reconhecimento, análise e avaliação de
segurança de redes. Desenvolvida inteiramente com a biblioteca padrão (stdlib),
sem dependências externas. Oferece, em uma única CLI, funcionalidades que
normalmente exigem múltiplas ferramentas especializadas: descoberta de hosts,
varredura de portas, identificação de serviços, fingerprinting de SO, observação
HTTP/HTTPS, saída estruturada (JSON/CSV), topologia de rede, avaliação de
segurança, vulnerabilidades, captura de tráfego PCAP, sistema de plugins e
relatórios técnicos.

Use somente em hosts e redes para os quais você tenha autorização explícita.

## Estado atual

- **487 testes automatizados** passando (suite `unittest` completa).
- **13 comandos CLI**: `scan`, `discover`, `services`, `http`, `topology`,
  `security`, `plugins`, `traffic`, `vuln`, `cve`, `report`, `profiles`,
  `knowledge`, mais comunicação (`connect`, `listen`, `udp-connect`,
  `udp-listen`).
- **Saída estruturada**: `--format json|csv` em todos os comandos de observação.
- Banner ASCII próprio exibido em azul no terminal; saídas redirecionadas ficam
  sem códigos ANSI.
- Entrada pela linha de comando com validação de IPv4/hostname, porta e timeout.
- Resolução de hostname pelo resolver do sistema, limitada a endereços IPv4.
- Varredura concorrente dos pares IP/porta, com até 10 workers por padrão e
  máximo configurável de 128.
- Perfis de portas em SQLite local (`default`, `web`, `database` e `mail`),
  com comandos para listar, criar, editar e excluir perfis.
- Consulta dos registros de serviço/porta armazenados localmente.
- Atualização manual dos registros de serviço/porta a partir do CSV da IANA.
- Probe TCP com resultado `open`, `closed` ou `unknown`; o motivo de `unknown`
  pode ser `timeout`, `connection_reset` ou `socket_error`.
- Probe UDP que diferencia resposta, ICMP de porta inalcançável e ausência de
  resposta (`open|filtered`).
- Comunicação básica separada do scanner: cliente TCP/UDP, listener TCP de uma
  conexão e listener UDP com resposta ao último peer observado.
- Lista pequena de portas padrão; também é possível escolher uma porta.
- Descoberta de hosts IPv4 por alcançabilidade TCP no comando `discover`, para
  um endereço, hostname ou bloco CIDR de até 1024 endereços.
- Identificação de serviços TCP por banner passivo no comando `services`, com
  evidência observada e nível de confiança explícito (`high`/`medium`).
- Observação de respostas HTTP/HTTPS no comando `http`: uma requisição `HEAD`,
  leitura apenas do cabeçalho da resposta, sem seguir redirecionamentos nem ler
  corpo. Em HTTPS registra versão, cifra e impressão SHA-256 do certificado
  observado, sem validar a cadeia de confiança.
- Topologia e inventário no comando `topology`: correlaciona resultados de
  `discover`, `scan`, `services` e `--os-fingerprint` em um grafo lógico de
  ativos (hosts/portas) e relações (host-serviço, mesma rede, mesmo SO), com
  exportação JSON/CSV.
- Avaliação de segurança no comando `security`: verifica protocolos sem
  criptografia, portas abertas não identificadas, serviços em portas não padrão,
  HTTPS sem validação de certificado e banners SSH antigos.
- Avaliação de vulnerabilidades no comando `vuln`: OpenSSH desatualizado, versão
  TLS obsoleta, interface de administração exposta, HTTPS sem validação de
  certificado, divulgação de versão de serviço.
- Sistema de scripts/plugins no comando `plugins`: categorias, manifestos,
  controle de permissões, timeouts e isolamento de falhas.
- Captura e análise de tráfego no comando `traffic`: leitura de PCAP, decodificação
  de Ethernet/IPv4/TCP/UDP/DNS/HTTP, filtros e estatísticas.
- Relatório técnico e inventário de ativos no comando `report`: consolida
  resultados de múltiplas execuções em relatórios JSON/CSV/texto.
- Fingerprint de SO passivo na opção `--os-fingerprint`: estados `unknown`,
  `possible` ou `probable`, confiança limitada (máximo 0.6).
- **Inteligência de vulnerabilidades**: comando `cve` (subcomandos `list`,
  `show`, `search`, `stats`) sobre base local SQLite, com registros validados
  contra fontes primárias e motor de avaliação baseado em evidências
  (`POSSIBLE`, `CONFIRMED`, `NOT_AFFECTED`, `PATCHED`, `INCONCLUSIVE`).

O scan de portas continua aceitando um único alvo (resolvido para um ou mais
endereços IPv4). Não há scan de portas sobre um bloco CIDR, nem captura de
tráfego em tempo real sem privilégios de root.

## Requisitos e instalação

Requer Python 3.10 ou mais recente. O projeto usa apenas a biblioteca padrão;
não há dependências externas para instalar.

Clone ou baixe o projeto e execute os comandos a partir da pasta que contém
`main.py`.

## Requisitos e instalação

Requer Python 3.10 ou mais recente. O projeto usa apenas a biblioteca padrão;
não há dependências externas para instalar.

Clone ou baixe o projeto e execute os comandos a partir da pasta que contém
`main.py`.

## Uso

### Argumentos disponíveis

| Argumento | Função |
|---|---|
| `-p`, `--port` | Verifica uma porta específica. |
| `-t`, `--timeout` | Define o timeout do probe. |
| `--concurrency` | Define o máximo de probes concorrentes (1–128; padrão 10). |
| `-m`, `--mode` | Seleciona `tcp` ou `udp`. |
| `--profile` | Seleciona um perfil local de portas. |
| `--update-knowledge` | Atualiza a base local com registros da IANA. |
| `--os-fingerprint` | Solicita uma avaliação passiva de SO (TCP) para cada endereço resolvido. |
| `-v`, `--verbose` | Mostra detalhes disponíveis do probe. |
| `--format` | `text` (padrão), `json` ou `csv`; JSON/CSV em stdout, diagnóstico em stderr. |

Todos os comandos de observação (`scan`, `discover`, `services`, `http`,
`topology`, `security`, `vuln`) aceitam `--format` para exportar resultados.

Também é possível consultar a ajuda no terminal:

```bash
python3 main.py --help
```

Varredura TCP das portas padrão:

```bash
python3 main.py 192.168.1.10
```

Verificar uma porta TCP específica (sem consultar a base de perfis):

```bash
python3 main.py 192.168.1.10 --port 443
```

Executar até 20 probes em paralelo:

```bash
python3 main.py example.com --profile web --concurrency 20
```

Resolver um hostname e verificar TCP/443 em cada endereço IPv4 retornado:

```bash
python3 main.py example.com --port 443
```

Escolher um perfil local:

```bash
python3 main.py example.com --profile web
python3 main.py 192.168.1.10 --profile database
```

Atualizar os registros IANA armazenados localmente:

```bash
python3 main.py --update-knowledge
```

Probe UDP em uma porta específica, com timeout de dois segundos:

```bash
python3 main.py 192.168.1.10 --mode udp --port 53 --timeout 2
```

Mostrar detalhes disponíveis:

```bash
python3 main.py 192.168.1.10 --verbose
```

Solicitar também o estado atual da avaliação de SO (ainda inconclusiva):

```bash
python3 main.py 192.168.1.10 --os-fingerprint
```

## Descoberta de hosts

O comando `discover` procura hosts alcançáveis em um endereço IPv4, hostname ou
bloco CIDR. A alcançabilidade é medida apenas por TCP: uma conexão aceita ou
recusada (RST) prova que o host respondeu. Esse comando faz parte do produto e
não executa scan de portas.

```bash
python3 main.py discover 192.168.1.0/24
```

Escolher as portas usadas como sinal e mostrar também os hosts sem resposta:

```bash
python3 main.py discover 192.168.1.10 --ports 22,80,443 --timeout 1 -v
```

Opções do comando:

| Argumento | Função |
|---|---|
| `target` | IPv4, hostname ou CIDR com até 1024 endereços. |
| `--ports` | Lista de portas TCP separadas por vírgula (até 32 distintas; padrão `22,80,443`). |
| `--timeout` | Timeout por probe em segundos (padrão 1; máximo 300). |
| `--concurrency` | Máximo de hosts sondados ao mesmo tempo (1–128; padrão 10). |
| `-v`, `--verbose` | Mostra também os hosts classificados como `unresponsive`. |

A lista de `--ports` preserva a ordem informada e remove repetições: `80,443,80`
equivale a `80,443`. Blocos CIDR com bits de host são normalizados para o
endereço de rede: `192.168.1.7/30` é interpretado como `192.168.1.4/30`. O
limite de 1024 endereços vale tanto para blocos CIDR quanto para o total de
endereços IPv4 devolvidos pela resolução de um hostname.

Sem `-v`, apenas hosts com resposta são impressos em stdout; o resumo
(`N host(s) up out of M scanned`) vai para stderr. A saída é determinística e
segue a ordem dos endereços no bloco.

Um resultado `up` significa que houve resposta em pelo menos uma porta: conexão
aceita (`open`) ou recusada (`closed (RST)`). As portas são tentadas em ordem e
a primeira resposta encerra os testes daquele host. `unresponsive` significa que
nenhuma porta respondeu nem recusou dentro do timeout — o host pode estar
desligado ou um firewall pode descartar os probes; o comando não afirma que o
host esteja inativo. ICMP, ARP e SYN scan não são usados.

O limite de 1024 endereços evita varreduras acidentais de blocos grandes. Para
blocos maiores, reduza o escopo explicitamente; o limite não é configurável
nesta versão. O teto de 300 segundos por probe limita quanto tempo sockets podem
ficar ocupados em uma execução. Use o comando somente em redes para as quais
você tem autorização explícita.

## Perfis e registros locais

O comando `profiles` administra os perfis de portas guardados no SQLite local.
Listar os perfis e as quantidades de portas por protocolo:

```bash
python3 main.py profiles list
```

Ver as portas de um perfil:

```bash
python3 main.py profiles show web
```

Criar um perfil vazio, adicionar e remover portas:

```bash
python3 main.py profiles create lab
python3 main.py profiles add lab tcp 9000
python3 main.py profiles remove lab tcp 9000
```

Excluir um perfil criado pelo usuário:

```bash
python3 main.py profiles delete lab
```

Os perfis embutidos (`default`, `web`, `database`, `mail`) podem receber e perder
portas, mas não podem ser excluídos. As alterações valem apenas para a base
local e não mudam `knowledge/profiles.json`. Nomes de perfil usam letras,
dígitos, `_` e `-`, com até 64 caracteres.

O comando `knowledge` consulta os registros de serviço/porta que já estiverem na
base local, sem acessar a internet:

```bash
python3 main.py knowledge lookup 443 tcp
```

Um registro da IANA descreve uma atribuição de serviço, não prova de que o
serviço esteja ativo na porta observada. Se a base ainda não tiver sido
atualizada, o comando informa que não há registros locais. Caracteres de
controle vindos dos registros (por exemplo, sequências ANSI) são exibidos de
forma escapada para não alterar o terminal.

Editar um perfil embutido é uma decisão consciente: o novo conjunto passa a ser
usado pelo scan com `--profile` até que outra edição seja feita. A exclusão
continua bloqueada tanto na CLI quanto na camada de dados.

## Identificação de serviços

O comando `services` conecta às portas TCP indicadas, lê o banner inicial sem
enviar requisição de aplicação e apresenta um candidato de serviço com a
evidência observada e o nível de confiança:

```bash
python3 main.py services 192.168.1.10 --ports 22,25,110,143,443
```

Com `-v`, cada porta também mostra as limitações da identificação:

```bash
python3 main.py services 192.168.1.10 --ports 22,80 --timeout 2 -v
```

| Argumento | Função |
|---|---|
| `target` | IPv4 ou hostname (não aceita CIDR nem URL). |
| `--ports` | Lista de portas TCP separadas por vírgula (até 32; padrão `22,80,443`). |
| `--timeout` | Timeout de conexão/leitura em segundos (padrão 2; máximo 30). |
| `--concurrency` | Máximo de probes simultâneos (1–128; padrão 10). |
| `-v`, `--verbose` | Mostra as limitações de cada identificação; a evidência é sempre exibida. |

Estados possíveis:

- `identified` — o banner corresponde a uma assinatura conhecida; a saída traz
  o serviço e a confiança (`high` ou `medium`).
- `unidentified` — houve conexão, mas nenhum banner foi recebido ou ele não
  corresponde a uma assinatura conhecida.
- `unreachable` — a conexão foi recusada ou expirou; não houve observação de
  serviço.

O resumo (`N service(s) identified out of M probed`) vai para stderr. O comando
não usa o número da porta como prova de serviço e não envia requisições de
aplicação; HTTP/HTTPS e outros protocolos que exigem o cliente falar primeiro
ficam para um incremento posterior.

A evidência de banner mostra a primeira linha recebida, truncada em 120
caracteres; uma quebra de linha encerra a amostra, e a leitura total é limitada
a 4096 bytes. Caracteres de controle são escapados na saída.

## Observações HTTP/HTTPS

O comando `http` envia uma única requisição `HEAD`, lê apenas o cabeçalho da
resposta e apresenta o status e cabeçalhos selecionados. O esquema é sempre
explícito; o número da porta nunca é usado para deduzir HTTP ou HTTPS:

```bash
python3 main.py http example.com --scheme https --ports 443 -v
python3 main.py http 192.168.1.10 --scheme http --ports 8080 --path /status
```

| Argumento | Função |
|---|---|
| `target` | IPv4 ou hostname (não aceita CIDR nem URL). |
| `--scheme` | `http` ou `https` (padrão `http`). |
| `--ports` | Lista de portas TCP (até 32; padrão 80 para `http`, 443 para `https`). |
| `--path` | Caminho da requisição (padrão `/`; até 2048 caracteres ASCII imprimíveis, sem espaços). |
| `--timeout` | Timeout de conexão/leitura em segundos (padrão 5; máximo 30). |
| `--concurrency` | Máximo de probes simultâneos (1–128; padrão 10). |
| `-v`, `--verbose` | Mostra cabeçalhos, detalhes de TLS e limitações. |

Estados possíveis:

- `observed` — uma linha de status HTTP válida foi recebida; a saída traz o
  código e o motivo.
- `unreachable` — a conexão foi recusada ou expirou; não houve resposta HTTP.
- `error` — a conexão foi estabelecida, mas o handshake TLS falhou, não houve
  resposta no timeout ou o payload não era uma resposta HTTP.

O comando não segue redirecionamentos e não lê o corpo: um `301`/`302` é
reportado como observado, sem buscar o destino. Em HTTPS, a cadeia de
certificados **não** é validada; a saída registra a versão TLS, a cifra e a
impressão SHA-256 do certificado apenas como observação, nunca como atestado de
confiança. O resumo (`N HTTP response(s) observed out of M probed`) vai para
stderr, e caracteres de controle são escapados na saída.

## Saída estruturada

Os comandos `scan`, `discover`, `services` e `http` aceitam `--format`:

```bash
python3 main.py 192.168.1.10 -p 443 --format json
python3 main.py discover 192.0.2.0/24 --ports 443 --format csv > hosts.csv
python3 main.py services 192.168.1.10 --ports 22,80 --format json | jq .
python3 main.py http example.com --scheme https --format json
```

| Formato | Comportamento |
|---|---|
| `text` | Padrão. Saída legível no terminal, com escape de caracteres de controle. |
| `json` | Um único array JSON em stdout, preservando números, `null`, listas e texto Unicode. |
| `csv` | Cabeçalho e linhas em stdout; valores aninhados (evidências, cabeçalhos HTTP e TLS) são achatados em uma célula. |

Regras comuns:

- Em `json`/`csv`, stdout contém apenas o documento; banner, resumos e erros vão
  para stderr. Assim o resultado pode ser redirecionado ou lido por `jq` sem
  limpeza.
- Os campos mantêm os nomes do modelo: `host`, `port`, `protocol`, `state`,
  `reason`, `detail`, `target` no scan; `host`, `state`, `port`, `evidence` em
  `discover`; serviço, confiança, evidências e limitações em `services`;
  status, cabeçalhos, TLS, evidências e limitações em `http`.
- Em `discover`, a saída estruturada inclui também hosts `unresponsive`; no
  texto eles só aparecem com `-v`. O estado continua sendo uma observação, não
  um veredito de que o host esteja desligado.
- Células CSV que começariam com `=`, `+`, `-`, `@`, tabulação ou retorno de
  carro recebem um apóstrofo inicial para não serem interpretadas como fórmula
  por planilhas. O JSON mantém o valor original.
- `--os-fingerprint` e `--update-knowledge` continuam exclusivos de
  `--format text`, porque não produzem um documento estruturado.

## Topologia e inventário

O comando `topology` corrige os resultados de `discover`, `scan`, `services`
e `--os-fingerprint` em um grafo lógico de ativos e relações. Cada host
descoberto vira um ativo; cada porta aberta vira um ativo de porta; cada
relação (host-serviço, mesma rede, mesmo SO) vira uma aresta com evidência,
método e nível de confiança.

```bash
python3 main.py topology 192.0.2.0/24 --ports 22,80,443 --timeout 1
python3 main.py topology 192.168.1.10 --include-services --include-os-fingerprint
python3 main.py topology 192.0.2.10 --format json | jq .
```

| Argumento | Função |
|---|---|
| `target` | IPv4, hostname ou CIDR com até 1024 endereços. |
| `--ports` | Lista de portas TCP para probing (até 32; padrão: portas do perfil `default`). |
| `--timeout` | Timeout por probe em segundos (padrão 1; máximo 300). |
| `--concurrency` | Máximo de probes simultâneos (1–128; padrão 10). |
| `--include-services` | Executa também identificação de serviços nas portas abertas. |
| `--include-os-fingerprint` | Executa também fingerprint passivo de SO nos hosts descobertos. |
| `-v`, `--verbose` | Mostra todas as relações, incluindo as de baixa confiança. |
| `--format` | `text` (padrão), `json` ou `csv`. JSON/CSV em stdout, resumo em stderr. |

O grafo distingue relações observadas (conexão TCP estabelecida, banner
recebido) de relações inferidas (mesma rede /24, mesmo SO baseado em banner).
Nenhuma conexão entre dispositivos é inventada apenas porque estão na mesma
sub-rede. A confiança é mantida baixa (`possible`/`probable` no máximo para
SO) porque banners podem ser forçados.

## Avaliação de segurança

O comando `security` executa verificações passivas de segurança sobre os
resultados de `scan`, `services`, `http` e `--os-fingerprint`. Nenhuma
exploração, autenticação ou alteração de estado do alvo é realizada.

```bash
python3 main.py security 192.0.2.10 --ports 22,80,443 --timeout 2
python3 main.py security 192.0.2.10 --include-http --include-os-fingerprint -v
python3 main.py security 192.0.2.10 --format json | jq .
```

| Argumento | Função |
|---|---|
| `target` | IPv4 ou hostname (não aceita CIDR nem URL). |
| `--ports` | Lista de portas TCP para avaliar (até 32; padrão: portas do perfil `default`). |
| `--timeout` | Timeout por probe em segundos (padrão 2; máximo 300). |
| `--concurrency` | Máximo de probes simultâneos (1–128; padrão 10). |
| `--include-http` | Executa também observação HTTP/HTTPS nas portas 80/443. |
| `--include-os-fingerprint` | Executa também fingerprint passivo de SO nos hosts descobertos. |
| `-v`, `--verbose` | Mostra todos os achados, incluindo os de nível informativo. |
| `--format` | `text` (padrão), `json` ou `csv`. JSON/CSV em stdout, resumo em stderr. |

Verificações executadas:

- **Protocolo sem criptografia** (`unencrypted-protocol`): porta aberta com
  FTP, Telnet, SMTP, HTTP, IMAP ou POP3 sem evidência de criptografia.
- **Porta aberta não identificada** (`unidentified-open-port`): porta aberta
  sem serviço reconhecido a partir do banner.
- **Serviço em porta não padrão** (`non-standard-port`): serviço conhecido
  (pela IANA) executado em porta diferente da padrão.
- **HTTPS sem validação de certificado** (`https-cert-not-validated`):
  resposta HTTPS observada, mas o scanner não valida a cadeia TLS por design.
- **Versão antiga do OpenSSH** (`old-ssh-version`): banner SSH indicando
  versão antiga (possível, não confirmado, pois banners podem ser forçados).

Cada achado registra severidade (`info`/`low`/`medium`/`high`/`critical`),
confiança (`confirmed`/`probable`/`possible`/`inconclusive`), evidência,
recomendação e limitações. Nenhum achado afirma vulnerabilidade confirmada
sem evidência suficiente.

## Avaliação de vulnerabilidades

O comando `vuln` executa verificações passivas de vulnerabilidade sobre os
resultados de `scan`, `services`, `http` e `--os-fingerprint`. Nenhuma
exploração ou validação ativa de exploração é realizada.

```bash
python3 main.py vuln 192.0.2.10 --ports 22,80,443 --timeout 2
python3 main.py vuln 192.0.2.10 --include-http --include-os-fingerprint -v
python3 main.py vuln 192.0.2.10 --format json | jq .
```

| Argumento | Função |
|---|---|
| `target` | IPv4 ou hostname (não aceita CIDR nem URL). |
| `--ports` | Lista de portas TCP para avaliar (até 32; padrão: portas do perfil `default`). |
| `--timeout` | Timeout por probe em segundos (padrão 2; máximo 300). |
| `--concurrency` | Máximo de probes simultâneos (1–128; padrão 10). |
| `--include-http` | Executa também observação HTTP/HTTPS nas portas 80/443. |
| `--include-os-fingerprint` | Executa também fingerprint passivo de SO nos hosts descobertos. |
| `-v`, `--verbose` | Mostra todas as vulnerabilidades, incluindo as de nível informativo. |
| `--format` | `text` (padrão), `json` ou `csv`. JSON/CSV em stdout, resumo em stderr. |

Verificações executadas:

- **OpenSSH desatualizado** (`VULN-OLD-SSH`): banner SSH indicando versão antiga
  (possível, não confirmado).
- **Versão TLS obsoleta** (`VULN-OBSOLETE-TLS`): SSLv2, SSLv3, TLS 1.0 ou TLS 1.1
  em uso (alta severidade para SSLv2/SSLv3, média para TLS 1.0/1.1).
- **Interface de administração exposta** (`VULN-ADMIN-EXPOSED`): porta de
  administração (8080, 8443, 10000, 3389, 5900, 27017, 6379, etc.) aberta.
- **HTTPS sem validação de certificado** (`VULN-HTTPS-NO-CERT`): resposta HTTPS
  observada, mas o scanner não valida a cadeia TLS por design.
- **Divulgação de versão de serviço** (`VULN-VERSION-DISCLOSE`): banner revela
  número de versão do serviço.

Cada vulnerabilidade registra severidade (`info`/`low`/`medium`/`high`/
`critical`), confiança (`confirmed`/`probable`/`possible`/`inconclusive`),
evidência, recomendação e referências. Nenhuma vulnerabilidade afirma exploração
confirmada sem evidência de validação ativa.

## Relatório técnico e inventário de ativos

O comando `report` consolida resultados de múltiplas execuções do scanner em
relatórios técnicos com inventário de ativos, resumo de achados, vulnerabilidades
e histórico de execuções.

```bash
python3 main.py report inventory --target 192.0.2.10 --ports 22,80,443 --timeout 2
python3 main.py report generate --target 192.0.2.10 --include-security --include-vuln -v
python3 main.py report generate --report-id report-2026-12 --format json | jq .
```

### Subcomandos

| Subcomando | Função |
|---|---|
| `generate` | Gera um relatório técnico consolidado |
| `inventory` | Exibe resumo do inventário de ativos |

### Opções do `report generate`

| Opção | Função |
|---|---|
| `--report-id ID` | Identificador do relatório (padrão: report-1) |
| `--title TÍTULO` | Título do relatório (padrão: "Network Scanner Technical Report") |
| `--target` | IPv4 ou hostname para incluir no relatório |
| `--ports` | Lista de portas TCP para probing (até 32; padrão: perfil `default`) |
| `--timeout` | Timeout por probe em segundos (padrão 2; máximo 300) |
| `--concurrency` | Máximo de probes simultâneos (1–128; padrão 10) |
| `--include-http` | Executa também observação HTTP/HTTPS nas portas 80/443 |
| `--include-os-fingerprint` | Executa também fingerprint passivo de SO |
| `--include-security` | Executa também verificações de segurança |
| `--include-vuln` | Executa também verificações de vulnerabilidade |
| `-v`, `--verbose` | Mostra saída detalhada do relatório |
| `--format` | text (padrão), json ou csv |

### Inventário de ativos

O inventário consolida ativos observados em múltiplas execuções, agregando
serviços, portas abertas, informações de SO e contagem de observações por
endereço IP.

## Sistema de scripts e plugins

O comando `plugins` gerencia e executa scripts/plugins inspirados conceitualmente
no NSE do Nmap. Plugins são módulos Python que expõem um manifesto (`MANIFEST`)
e uma função de execução (`run`). A execução é controlada com permissões,
timeouts, limites de concorrência e isolamento de falhas.

```bash
python3 main.py plugins categories
python3 main.py plugins list
python3 main.py plugins run example.banner_check --param target=127.0.0.1 --param port=22 --permission network_scan
python3 main.py plugins run example.banner_check --format json
```

### Subcomandos

| Subcomando | Função |
|---|---|
| `categories` | Lista categorias de plugin com requisitos e limites |
| `list` | Lista plugins disponíveis (opcionalmente filtrados por `--category`) |
| `run IDENTIFIER` | Executa um plugin com parâmetros `--param KEY=VALUE` |

### Categorias de plugin

| Categoria | Requer autorização | Requer confirmação | Concorrência máx. | Timeout |
|---|---|---|---|---|
| discovery | Não | Não | 128 | 1s–300s |
| audit | Não | Não | 32 | 5s–60s |
| vuln | Sim | Não | 16 | 10s–60s |
| auth_audit | Sim | Sim | 4 | 15s–120s |
| protocol | Não | Não | 32 | 5s–60s |
| forensics | Não | Não | 16 | 10s–60s |
| intrusive | Sim | Sim | 2 | 30s–300s |

### Contrato de plugin

Todo plugin deve expor:

- `MANIFEST`: um `PluginManifest` com identificador, nome, versão, autor,
  descrição, categoria, compatibilidade, parâmetros, requisitos, permissões,
  limites operacionais, tipo de execução e formato de resultado.
- `run(params)`: função que recebe os parâmetros validados e retorna o resultado.

Plugins são carregados de um diretório com `plugins.load_from_directory()`.
Nenhum plugin tem acesso irrestrito ao sistema operacional; permissões são
validadas antes da execução.

Exemplo de plugin em `examples/plugins/example_banner_check.py`.

## Captura e análise de tráfego

O comando `traffic` lê arquivos PCAP/PCAPNG, decodifica protocolos de rede
(Ethernet, IPv4, TCP, UDP, DNS, HTTP), aplica filtros e produz estatísticas.
A captura em tempo real requer privilégios de root (raw sockets).

```bash
python3 main.py traffic read capture.pcap --limit 50
python3 main.py traffic stats capture.pcap --format json
python3 main.py traffic read capture.pcap --host 192.168.1.10 --port 80 --protocol tcp -v
python3 main.py traffic live --timeout 30 --max-packets 5000   # requer root
```

### Subcomandos

| Subcomando | Função |
|---|---|
| `read FILE` | Lê e exibe pacotes de um arquivo PCAP |
| `stats FILE` | Estatísticas de tráfego de um arquivo PCAP |
| `live` | Captura em tempo real (requer root) |

### Opções do `read`

| Opção | Função |
|---|---|
| `--limit N` | Máximo de pacotes a exibir (0 = todos) |
| `--host IP` | Filtra por endereço IP (origem ou destino) |
| `--port N` | Filtra por porta TCP/UDP |
| `--protocol PROTO` | Filtra por protocolo (tcp, udp, dns, http) |
| `-v`, `--verbose` | Mostra detalhes completos dos pacotes |
| `--format` | text (padrão), json ou csv |

### Decodificadores suportados

- **Ethernet**: endereços MAC e ethertype
- **IPv4**: endereços IP, protocolo, TTL
- **TCP**: portas, flags (SYN, ACK, FIN, RST, PSH, URG), tamanho do payload
- **UDP**: portas, comprimento
- **DNS**: ID da transação, consultas (quando na porta 53)
- **HTTP**: método, caminho, versão, código de status, cabeçalhos

### Limitações

- Leitura de PCAP não requer privilégios; captura em tempo real requer root.
- Não há captura ao vivo sem privilégios de raw sockets.
- Decodificação é best-effort: pacotes malformados são ignorados silenciosamente.

## Comunicação de rede

Os comandos de comunicação trocam bytes diretamente e são separados dos probes
de discovery. Eles não interpretam HTTP, FTP, SMTP ou outro protocolo de
aplicação. As opções de cada comando estão em `python3 main.py COMMAND --help`.

Cliente TCP interativo:

```bash
python3 main.py connect 127.0.0.1 4444 --timeout 30
```

Listener TCP para uma conexão por vez. Abra um terminal e execute:

```bash
python3 main.py listen 4444
```

Em outro terminal, conecte ao listener:

```bash
python3 main.py connect 127.0.0.1 4444
```

Cliente e listener UDP:

```bash
python3 main.py udp-listen 4444
python3 main.py udp-connect 127.0.0.1 4444
```

Listeners vinculam `127.0.0.1` por padrão, ficando acessíveis somente na
máquina local. Para um laboratório autorizado, um endereço de bind pode ser
escolhido explicitamente, por exemplo `--bind-address 0.0.0.0`, que aceita
conexões pelas interfaces IPv4 disponíveis.

Clientes aceitam `--source-address` e `--source-port` para selecionar o endpoint
local. `--source-port` aceita `0` para deixar o sistema escolher uma porta ou
uma porta entre 1 e 65535; portas privilegiadas podem exigir permissões do
sistema operacional. `--timeout` define o timeout base (30 segundos por padrão).
Nos comandos TCP, `--connect-timeout` pode substituir esse valor para o
handshake/aceitação e `--receive-timeout` para a inatividade na sessão. UDP não
tem handshake e usa `--receive-timeout`. A resolução DNS usa o resolver do
sistema e não está limitada por esses valores. Se um timeout de conexão ou
recepção ocorrer, a CLI mostra o erro e fecha o socket.

TCP é um fluxo: limites de chamadas de escrita/leitura não correspondem a
mensagens. UDP preserva datagramas: cada leitura enviada pelo terminal é
transportada como um datagrama de até 4096 bytes. O cliente UDP seleciona um
peer sem handshake e só envia quando recebe dados de stdin. O listener UDP
mostra a origem no stderr e direciona respostas digitadas ao remetente do
datagrama recebido mais recentemente.

A ponte usa stdin/stdout binários, sem decodificar ou modificar o payload. O
status e o banner dos comandos de comunicação vão para stderr, mantendo stdout
disponível para os bytes recebidos. Em TCP, EOF em stdin encerra o lado de envio
e permite receber a resposta final; `Ctrl+C` encerra a sessão. No UDP client,
EOF envia os dados pendentes e aguarda um datagrama de resposta até o timeout.
O listener TCP aceita uma única conexão; o UDP listener atende datagramas de
forma sequencial. O modo interativo requer stdin compatível com o selector da
plataforma; terminais POSIX são suportados diretamente.

O listener TCP define `SO_REUSEADDR` antes do bind para facilitar a reutilização
do endereço local após encerrar e reiniciar o listener. Isso não habilita
clientes simultâneos nem encaminhamento de portas.

Não há TLS, proxy, forwarding, IPv6, autenticação ou execução remota de comandos.
Use os listeners apenas em interfaces/redes autorizadas.

O target aceita IPv4 ou hostname, mas não URL completa. Hostnames são resolvidos
pelo sistema operacional; somente endereços IPv4 são usados nesta versão. Se
houver vários endereços, todos são consultados e duplicatas são removidas. A
saída mantém o hostname original junto ao IP utilizado. Os resultados são
apresentados na ordem de IPs e portas selecionados, mesmo quando os probes
terminam em outra ordem. IPv6 não é suportado. `--port` aceita um único número
entre 1 e 65535 e ignora a base local. Sem essa opção, o perfil selecionado
fornece as portas consultadas.

`--concurrency` aceita de 1 a 128 workers e usa 10 por padrão. O número efetivo
de workers não excede a quantidade de probes pendentes. Cada probe continua
usando o timeout configurado por `--timeout`; esse limite se aplica ao socket de
cada probe, não à duração total da varredura. Se uma tarefa levantar uma exceção
inesperada, a CLI reporta o erro para aquele IP/porta, continua apresentando os
demais resultados e termina com código 1. Erros de socket esperados são
convertidos pelo probe em `ScanResult` como antes.

O perfil `default` preserva a lista pequena anterior. `web`, `database` e `mail`
são conjuntos locais de portas por protocolo. Eles são inicializados no SQLite
quando ainda não existem e podem ser editados com o comando `profiles`; uma
edição feita pelo usuário não é sobrescrita nas execuções seguintes. Perfis
novos acrescentados ao arquivo `knowledge/profiles.json` em versões futuras são
incluídos na próxima abertura do banco.

O banco fica em `~/.network-scanner/knowledge.sqlite3`. Para usar outro caminho,
defina `NETWORK_SCANNER_DB_PATH`. A base padrão é criada localmente e não exige
internet. Somente `--update-knowledge` acessa a fonte externa.

## Arquitetura atual

```text
CLI/parser.py       argumentos e validação de target/opções
CLI/output.py       serialização de resultados em JSON e CSV
main.py             coordena scan, comunicação e apresentação
network/__init__.py pacote isolado para comunicação TCP/UDP
discovery/dns.py    resolução do target para IPv4
discovery/result.py formato compartilhado ScanResult
discovery/hosts.py  descoberta de hosts IPv4 por alcançabilidade TCP
discovery/tcp.py    probe TCP
discovery/udp.py    probe UDP
fingerprint/OS.py  modelos para representar avaliação e evidências de SO
fingerprint/service.py identificação de serviços por banner TCP
fingerprint/http.py observação de resposta HTTP/HTTPS por requisição HEAD
network/client.py   criação de sessões TCP/UDP cliente
network/server.py   listeners TCP/UDP e aceitação de um peer TCP
network/session.py  envio/recebimento de bytes e ciclo de vida do socket
network/interactive.py ponte de stdin/stdout com selector
network/errors.py   erros esperados da camada de comunicação
knowledge/api.py    download e validação do CSV IANA
knowledge/database.py schema SQLite e perfis iniciais
knowledge/repository.py consultas, edição de perfis e substituição transacional dos dados IANA
knowledge/vuln_models.py modelos da base de inteligência de vulnerabilidades
knowledge/vuln_repository.py persistência e consulta de vulnerabilidades (SQL parametrizado)
knowledge/vuln_seed.py base inicial validada contra fontes primárias
assessment/vuln_engine.py motor de avaliação baseado em evidências
knowledge/models.py modelo de entrada da base
knowledge/profiles.json perfis locais usados na seleção de portas
```

Fluxo dos dados:

```text
atualização: IANA CSV → validação → transação SQLite
perfis:      CLI profiles → validação do nome/protocolo/porta → transação SQLite
             → perfis e associações de porta → terminal
consulta:    CLI knowledge → repositório local → registros de serviço/porta
scan:        CLI → perfil/repositório local → resolução IPv4 → ThreadPoolExecutor
             → probes TCP/UDP → ScanResult → terminal ou render_rows → stdout
discovery:   CLI discover → expansão de IPv4/hostname/CIDR → ThreadPoolExecutor
             → alcançabilidade TCP → HostResult → terminal/render_rows + resumo
services:    CLI services → resolução IPv4 → ThreadPoolExecutor → conexão TCP
             → leitura de banner → ServiceIdentification → terminal/render_rows
http:        CLI http → resolução IPv4 → ThreadPoolExecutor → conexão (TLS
             opcional) → HEAD → leitura do cabeçalho → HttpObservation
             → terminal/render_rows
communication: CLI command → network client/listener → NetworkSession
               → interactive byte bridge → stdout/stderr
```

Os módulos de discovery e fingerprint não imprimem resultados. A serialização
estruturada fica em `CLI/output.py`, que recebe os modelos e devolve texto; o
orquestrador decide quando imprimir e mantém resumos/erros em stderr.

## Interpretação e limitações

- TCP `open` significa que a conexão foi estabelecida; `closed` significa que
  a conexão foi recusada; timeout e outros erros ficam como `unknown`. O campo
  `reason` categoriza timeout, reset da conexão ou erro de socket; `detail`
  pode conter a classe e mensagem da exceção original. `reason` é opcional para
  manter compatibilidade com resultados construídos sem essa informação.
- UDP não tem handshake. Uma resposta indica `open`; um ICMP de porta
  inalcançável indica `closed`; silêncio até o timeout é `open|filtered`, não
  uma confirmação de que a porta está aberta ou fechada. Nesse caso, `reason`
  pode ser `timeout`, sem alterar o estado UDP.
- O probe UDP envia um datagrama vazio. Alguns serviços ignoram esse pacote ou
  esperam uma mensagem específica, então a ausência de resposta é comum.
- `discover` usa TCP connect como sinal de alcançabilidade. Aceitar ou recusar
  (RST) prova que o host respondeu; silêncio em todas as portas é
  `unresponsive` e não prova que o host está desligado. Firewalls que descartam
  os probes produzem o mesmo resultado de um host inativo.
- Probes UDP em portas de amplificadores conhecidos, como DNS, NTP e memcached,
  podem gerar respostas e um volume de tráfego desproporcional ao datagrama
  enviado (amplificação). Execute esses probes somente contra alvos e portas
  dentro de um escopo explicitamente autorizado.
- A fonte externa é o [registro de nomes de serviços e portas da IANA](https://www.iana.org/assignments/service-names-port-numbers).
  Ele oferece CSV, XML, HTML e texto simples, mas não uma API REST; o cliente usa o CSV oficial
  e não roda durante um scan. Os registros de protocolo da IANA podem ser
  reutilizados sob [CC0](https://www.iana.org/help/licensing-terms).
- Um serviço registrado pela IANA é uma atribuição, não evidência de que esse
  serviço esteja ativo na porta observada. O perfil `default` é uma escolha
  local de varredura e não é gerado automaticamente pelo registro.
- A atualização valida o CSV inteiro antes de substituir as linhas da fonte
  IANA numa transação SQLite. Falhas de download, parsing ou gravação preservam
  os registros IANA anteriores.
- Resultados dependem de firewall, rota, permissões e comportamento do host
  remoto. A identificação de serviços por banner é uma observação parcial e não
  deve ser tratado como uma avaliação completa de segurança.
- `--os-fingerprint` faz apenas uma conexão TCP por endereço e lê o banner
  espontâneo. TTL recebido, opções TCP, MSS, window scale, timestamps e campos
  IP como DF/IP ID não são coletados pelos sockets usados atualmente; portanto,
  nenhum resultado de SO deve ser lido como certeza. TTL observado também pode
  ter sido decrementado por roteadores e não identifica sozinho um sistema
  operacional. Os campos/protocolos são definidos nos padrões
  [IPv4](https://www.rfc-editor.org/rfc/rfc791.html),
  [TCP](https://www.rfc-editor.org/rfc/rfc9293.html) e extensões TCP
  [Window Scale/Timestamps](https://www.rfc-editor.org/rfc/rfc7323.html).
- Banners podem ser forçados ou genéricos; a confiança é mantida baixa
  (`possible`/`probable` no máximo) justamente por isso.
- Os perfis iniciais são dados de configuração e não uma lista abrangente de
  serviços.
- Editar um perfil altera somente a base local; `knowledge/profiles.json`
  permanece intacto. Perfis embutidos não podem ser excluídos, e alterações
  futuras nesse arquivo não sobrescrevem perfis que já existem no banco.
- `profiles` e `knowledge` não acessam a rede. A atualização dos registros da
  IANA continua sendo uma ação explícita de `--update-knowledge`.
- `services` lê apenas o banner inicial enviado pelo servidor; não envia
  requisição de aplicação. Serviços que esperam o cliente falar primeiro
  aparecem como `unidentified`, e isso não prova que a porta esteja inativa.
- Um banner reconhecido sustenta uma hipótese, não uma certeza: `high` indica
  um marcador específico do protocolo (SSH, TLS, RFB, AMQP) e `medium` indica
  uma saudação característica (SMTP, FTP, IMAP, POP3, MySQL). O comando não usa
  o número da porta como prova de serviço, porque a atribuição da IANA não
  demonstra o que está escutando.
- `http` fala HTTP ou HTTPS conforme `--scheme`, nunca conforme a porta. Ele não
  segue redirecionamentos, não lê corpo e não valida a cadeia de certificados:
  uma resposta `observed` descreve o que o servidor devolveu, não que o
  certificado seja confiável ou que o conteúdo seja seguro. Por isso a saída
  HTTPS traz `[cert not validated]` mesmo sem `-v`.
- `--format json|csv` produz um documento único ao final da execução; não há
  streaming linha a linha nem garantia de schema versionado. Campos podem ser
  acrescentados em versões futuras, então consumidores devem selecionar os
  campos de que precisam em vez de exigir um conjunto fechado.
- O escape de fórmulas do CSV é uma proteção de apresentação. Ele altera o
  valor apenas na célula do CSV; o JSON continua com o texto original, e um
  consumidor que tratar o CSV como dados puros deve remover o apóstrofo.
- Em `http`, `--concurrency` e `--timeout` se multiplicam: até 128 probes
  simultâneos segurando sockets por até 30 s. Em máquinas com `ulimit -n` baixo,
  reduza ambos. O esgotamento de descritores é reportado como condição local,
  não como estado do alvo.

## Integração com GitHub MCP

O projeto suporta integração com servidores MCP (Model Context Protocol).
O servidor do GitHub pode ser configurado para acessar repositórios e issues:

```bash
opencode mcp add github -- npx @modelcontextprotocol/server-github --env GITHUB_PERSONAL_ACCESS_TOKEN="seu_token"
opencode mcp auth github
```

O token do GitHub deve ser configurado como variável de ambiente
(`GITHUB_PERSONAL_ACCESS_TOKEN`) e ter as permissões necessárias para as
operações desejadas.

## Inteligência de vulnerabilidades

O comando `cve` consulta a base local de inteligência de vulnerabilidades
armazenada no mesmo SQLite do conhecimento de portas
(`~/.network-scanner/knowledge.sqlite3`). A base é evolutiva: as tabelas de
portas/perfis existentes são preservadas e o schema de vulnerabilidades é
versionado em `schema_metadata`.

```bash
python3 main.py cve list --limit 20 --sort severity
python3 main.py cve show CVE-2024-6387 -v
python3 main.py cve search openssh
python3 main.py cve search --category DNS --severity critical
python3 main.py cve search --protocol TCP --format json
python3 main.py cve stats
```

| Subcomando | Função |
|---|---|
| `list` | Lista registros com paginação (`--limit`, `--offset`, `--sort`) |
| `show CVE-ID` | Consulta individual completa (`-v` inclui limitações detalhadas) |
| `search` | Filtros combináveis: `keyword`, `--product`, `--vendor`, `--category`, `--protocol`, `--severity`, `--cwe`, `--year`, `--exploitation-status`, `--verification-status` |
| `stats` | Totais por severidade, categoria, protocolo, fabricante, ano, exploração conhecida e qualidade dos registros |

Todos os filtros são aplicados como parâmetros SQL vinculados (nunca por
interpolação de string), prevenindo SQL injection.

### Base inicial validada

O banco é semeado de forma idempotente (`INSERT OR REPLACE` por CVE ID):
executar a inicialização repetidamente não duplica registros. Cada registro
declara sua origem em `source.kind`:

- `official` — dado publicado pela fonte primária (CNA/fabricante);
- `secondary` — fonte secundária confiável;
- `inferred` — inferência técnica do scanner;
- `unverified` — ainda não verificado.

Registros iniciais validados: `CVE-2024-6387` (OpenSSH 8.5p1–9.7p1 inclusive),
`CVE-2025-10230` (Samba WINS hook, três condições simultâneas),
`CVE-2026-143152` (Linux TCP FIN coalescing), `CVE-2024-26227`
(Windows DNS Server, exige privilégios de consulta DNS).

### Motor de avaliação baseado em evidências

O motor (`assessment/vuln_engine.py`) **não** associa uma porta aberta a uma
CVE. Ele compara a evidência coletada com o registro e classifica:

| Estado | Significado |
|---|---|
| `POSSIBLE` | Indicação compatível, porém insuficiente (ex.: banner remoto com versão na faixa afetada — backport possível) |
| `CONFIRMED` | Evidência suficiente conforme critérios documentados (ex.: inventário autenticado) |
| `NOT_AFFECTED` | Evidências demonstram que as condições não se aplicam |
| `PATCHED` | Evidência confiável de correção instalada (versão observada ≥ versão corrigida) |
| `INCONCLUSIVE` | Dados insuficientes (ex.: apenas estado de porta, sem versão) |

Exemplo de leitura honesta: um banner `SSH-2.0-OpenSSH_9.7p1` observado
remotamente produz `POSSIBLE`, nunca `CONFIRMED`, porque o banner não exclui
um backport da distribuição. A confirmação exige inventário autenticado.

### Limitações do scanner

- A base é local e estática; não há atualização automática a partir da Internet.
- A detecção remota de versão é limitada a banners e respostas de protocolo.
- O scanner não confirma vulnerabilidades: ele produz indicações com evidência
  e estado.
- PCAPs isolados não comprovam condições internas do kernel (ex.:
  CVE-2026-143152 exige identificação do ambiente e validação em laboratório).

## Testes

Os testes automatizados usam `unittest`. Testes unitários simulam sockets; testes
de integração usam somente loopback (`127.0.0.1`), sem hosts externos:

```bash
python3 -m unittest discover -s tests
```

Eles cobrem validação de IPv4/hostname, concorrência, parsing dos comandos de
comunicação, sessões TCP/UDP e trocas locais em loopback; resolução simulada
(sem depender de DNS externo), persistência SQLite, parsing da fonte, rollback,
consulta de perfis offline, estados básicos dos probes e descoberta de hosts
(expansão de IPv4/hostname/CIDR, classificação `up`/`unresponsive`, limite de
endereços e portas, além de alcançabilidade real em loopback). Os testes de
administração cobrem criação, edição e exclusão de perfis, proteção dos perfis
embutidos, persistência entre aberturas do banco e consulta de registros
locais. Os testes de serviços cobrem a classificação de banners, os estados
`identified`/`unidentified`/`unreachable`, o limite de leitura, o teto de
timeout, o escape de caracteres de controle e uma troca real de banner em
loopback. Os testes de HTTP/HTTPS cobrem parsing do cabeçalho, validação de
caminho, estados `observed`/`unreachable`/`error`, ausência de verificação TLS,
SNI por hostname, limite de leitura, escape de caracteres de controle e um
servidor HTTP real em loopback (incluindo redirecionamento não seguido). Os
testes de saída estruturada cobrem tipos nativos do JSON, achatamento de
evidências/cabeçalhos/TLS no CSV, escape de fórmulas, banner fora do stdout e
os fluxos JSON/CSV de `scan`, `discover`, `services` e `http`.
Os testes de inteligência de vulnerabilidades cobrem schema e migração, semeadura idempotente, modelos inválidos, paginação, filtros combinados, segurança contra SQL injection, ausência de invenção de números em base vazia, os cinco estados do motor de avaliação (incluindo banner remoto → `POSSIBLE` e porta isolada → `INCONCLUSIVE`), a CLI `cve` em texto/JSON/CSV, CVE inexistente, argumentos inválidos e códigos de retorno.
Nenhum teste depende da Internet. Uma checagem manual complementar pode usar um host de laboratório autorizado com
uma porta TCP conhecida como aberta e outra fechada, além de probes UDP com e
sem resposta. Resultados UDP sem resposta devem permanecer inconclusivos.

## Roadmap

Concluído: todas as fases do roadmap foram implementadas:

1. Descoberta de hosts IPv4 por alcançabilidade TCP (comando `discover`)
2. Administração de perfis/registros locais (comandos `profiles` e `knowledge`)
3. Identificação de serviços por banner passivo (comando `services`)
4. Observações HTTP/HTTPS por requisição `HEAD` (comando `http`)
5. Saída estruturada JSON/CSV (`--format`)
6. Fingerprint de sistema operacional (`--os-fingerprint`)
7. Topologia/inventário (comando `topology`)
8. Avaliação de segurança (comando `security`)
9. Sistema de scripts/plugins (comando `plugins`)
10. Captura e análise de tráfego (comando `traffic`)
11. Avaliação de vulnerabilidades (comando `vuln`)
12. Relatório técnico/inventário de ativos (comando `report`)

Futuro:
- Versionar o schema da saída estruturada quando houver consumidores estáveis.
- Melhorias de desempenho e escalabilidade.
- Novos plugins e verificações de vulnerabilidade.

O roadmap é uma direção de trabalho; itens futuros não fazem parte da versão
atual.
