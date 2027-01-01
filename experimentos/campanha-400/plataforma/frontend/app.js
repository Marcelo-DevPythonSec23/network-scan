// Plataforma de análise NEXUS — frontend em JS puro (sem framework),
// consumindo a API do backend em /api/*. Roteamento por hash (#/pagina).

const API = "/api";

async function buscarJSON(caminho) {
  const resposta = await fetch(API + caminho);
  if (!resposta.ok) throw new Error(`${caminho} -> HTTP ${resposta.status}`);
  return resposta.json();
}

const PAGINAS = [
  { id: "visao-geral", rotulo: "Visão geral", secao: null },
  { id: "diagnostico", rotulo: "Diagnóstico (D1/D2)", secao: "Sistemas de análise" },
  { id: "concordancia", rotulo: "Concordância TShark (C)", secao: null },
  { id: "memoria", rotulo: "Memória (M)", secao: null },
  { id: "throughput", rotulo: "Throughput (V)", secao: null },
  { id: "latencia", rotulo: "Latência (V)", secao: null },
  { id: "escalabilidade", rotulo: "Escalabilidade (M+V)", secao: null },
  { id: "explorador", rotulo: "Explorador de dados", secao: "Investigação" },
  { id: "bugs", rotulo: "Bugs e limitações", secao: null },
];

function montarBarraLateral(paginaAtiva) {
  const nav = document.querySelector("nav.barra-lateral");
  let html = `<div class="titulo">NEXUS · campanha-400</div>`;
  let secaoAnterior = undefined;
  for (const pagina of PAGINAS) {
    if (pagina.secao !== secaoAnterior && pagina.secao) {
      html += `<div class="secao">${pagina.secao}</div>`;
    }
    secaoAnterior = pagina.secao;
    html += `<a href="#/${pagina.id}" class="${pagina.id === paginaAtiva ? "ativo" : ""}">${pagina.rotulo}</a>`;
  }
  nav.innerHTML = html;
}

function pastilha(texto, classe) {
  return `<span class="pastilha ${classe}">${texto}</span>`;
}

function classePastilhaSituacao(situacao) {
  if (situacao === "sustentada") return "ok";
  if (situacao === "não sustentada") return "erro";
  if (situacao === "parcialmente sustentada") return "alerta";
  return "neutro";
}

// -- Página: visão geral -----------------------------------------------------

async function renderizarVisaoGeral(main) {
  main.innerHTML = `<h1>Visão geral experimental</h1>
    <div class="subtitulo">Carregando...</div>`;
  const dados = await buscarJSON("/visao_geral");
  const nomes = { M: "M — Memória", V: "V — Velocidade ao vivo", C: "C — Confiabilidade", D: "D — Falsos positivos/negativos" };

  let cartoes = "";
  for (const [chave, info] of Object.entries(dados.campanhas)) {
    const situacao = !info.coleta_oficial_iniciada
      ? pastilha("sem coleta oficial", "neutro")
      : info.pendentes > 0
        ? pastilha("em andamento", "alerta")
        : pastilha("completo", "ok");
    cartoes += `<div class="cartao">
      <div class="rotulo">${nomes[chave]}</div>
      <div class="valor">${info.concluidos}<span style="color:#556078;font-size:16px"> / ${info.planejado}</span></div>
      <div class="rodape">${situacao} · ${info.falhas} com status de falha registrado</div>
    </div>`;
  }

  let linhasHipoteses = "";
  for (const h of dados.hipoteses) {
    linhasHipoteses += `<tr>
      <td>${h.id}</td>
      <td>${h.descricao}</td>
      <td>${pastilha(h.situacao, classePastilhaSituacao(h.situacao))}</td>
      <td style="white-space:normal;max-width:420px">${h.detalhe}</td>
    </tr>`;
  }

  main.innerHTML = `
    <h1>Visão geral experimental</h1>
    <div class="subtitulo">4 campanhas × 400 testes planejados cada (1.600 no total). Dados lidos ao vivo de 01_dados_brutos/02_dados_analisados.</div>
    <div class="grade-cartoes">${cartoes}</div>
    <div class="painel">
      <h2>Hipóteses H1–H5</h2>
      <div class="como-ler">Como ler: a situação é recalculada a cada carregamento a partir de 02_dados_analisados — nunca um valor fixo. "Inconclusiva" significa dado insuficiente ainda, não "testado e sem resultado".</div>
      <div class="tabela-rolavel"><table class="tabela-dados">
        <thead><tr><th>ID</th><th>Descrição</th><th>Situação</th><th>Detalhe</th></tr></thead>
        <tbody>${linhasHipoteses}</tbody>
      </table></div>
    </div>
    <div class="aviso-dados-insuficientes">
      <b>Nota de integridade dos dados:</b> as campanhas M (memória) e V (velocidade ao vivo) ainda não têm
      coleta oficial rodada — as ferramentas estão prontas, mas nenhum teste oficial foi executado ainda.
      As páginas "Memória" e "Throughput" mostram isso explicitamente, em vez de um gráfico vazio ou inventado.
    </div>
  `;
}

// -- Página: diagnóstico (D1/D2) ---------------------------------------------

async function renderizarDiagnostico(main) {
  main.innerHTML = `<h1>Diagnóstico — matriz de confusão (D1) e serviços (D2)</h1><div class="subtitulo">Carregando...</div>`;
  const [matriz, h2, d2] = await Promise.all([
    buscarJSON("/d1/matriz_confusao"), buscarJSON("/d1/diferenca_perda"), buscarJSON("/d2/deteccao_servicos"),
  ]);

  const regras = [...new Set(matriz.itens.map((i) => i.regra))];
  window.__estadoDiagnostico = window.__estadoDiagnostico || { regra: regras[0] };

  function montarGraficos() {
    const regra = window.__estadoDiagnostico.regra;
    const linhasRegra = matriz.itens.filter((i) => i.regra === regra)
      .sort((a, b) => Number(a.perda_pct) - Number(b.perda_pct));

    const svgRevocacao = graficoBarras({
      titulo: `Revocação por nível de perda — ${regra}`,
      unidade: "", maximoEixoY: 1.05,
      itens: linhasRegra.map((l) => ({
        rotulo: l.perda_pct + "%", valor: Number(l.revocacao) || 0,
        icLo: l.revocacao_bootstrap_agrupado_lo ? Number(l.revocacao_bootstrap_agrupado_lo) : null,
        icHi: l.revocacao_bootstrap_agrupado_hi ? Number(l.revocacao_bootstrap_agrupado_hi) : null,
        cor: "#3ddc97",
      })),
    });
    const svgPrecisao = graficoBarras({
      titulo: `Precisão por nível de perda — ${regra}`,
      unidade: "", maximoEixoY: 1.05,
      itens: linhasRegra.map((l) => ({
        rotulo: l.perda_pct + "%", valor: Number(l.precisao) || 0,
        icLo: l.precisao_ic95_lo ? Number(l.precisao_ic95_lo) : null,
        icHi: l.precisao_ic95_hi ? Number(l.precisao_ic95_hi) : null,
        cor: "#5b9dff",
      })),
    });
    const svgMatriz = graficoBarrasEmpilhadas({
      itens: linhasRegra.map((l) => ({
        rotulo: l.perda_pct + "% perda", vp: Number(l.vp), fp: Number(l.fp), fn: Number(l.fn), vn: Number(l.vn),
      })),
    });

    document.getElementById("grafico-revocacao").innerHTML = svgRevocacao;
    document.getElementById("grafico-precisao").innerHTML = svgPrecisao;
    document.getElementById("grafico-matriz").innerHTML = svgMatriz;

    let linhasTabela = "";
    for (const l of linhasRegra) {
      linhasTabela += `<tr>
        <td>${l.perda_pct}%</td><td>${l.vp}</td><td>${l.fp}</td><td>${l.fn}</td><td>${l.vn}</td>
        <td>${Number(l.precisao).toFixed(3)}</td><td>${Number(l.revocacao).toFixed(3)}</td>
        <td>${l.f1 === "indefinido" ? "indefinido" : Number(l.f1).toFixed(3)}</td>
        <td>${l.mcc === "indefinido" ? "indefinido" : Number(l.mcc).toFixed(3)}</td>
      </tr>`;
    }
    document.getElementById("tabela-matriz-corpo").innerHTML = linhasTabela;
  }

  const linhasH2 = h2.itens.map((l) => `<tr>
    <td>${l.regra}</td><td>${l.n_bases_pareadas}</td>
    <td>${Number(l.diferenca_revocacao_20_menos_0).toFixed(3)}</td>
    <td>[${Number(l.ic95_lo).toFixed(3)}, ${Number(l.ic95_hi).toFixed(3)}]</td>
    <td>${Number(l.ic95_hi) < 0 ? pastilha("queda significativa", "erro") : pastilha("sem evidência de queda", "neutro")}</td>
  </tr>`).join("");

  const linhasD2 = d2.itens.map((l) => `<tr>
    <td>${l.servico}</td><td>${l.classe}</td><td>${l.n_avaliado}</td><td>${l.n_falha_ambiente}</td>
    <td>${l.n_detectado}</td>
    <td>${l.taxa_deteccao === "indefinido" ? "indefinido" : Number(l.taxa_deteccao).toFixed(3)}</td>
    <td>${l.ic95_lo !== "" ? `[${Number(l.ic95_lo).toFixed(3)}, ${Number(l.ic95_hi).toFixed(3)}]` : "—"}</td>
  </tr>`).join("");

  const niveisPerda = [...new Set(matriz.itens.map((i) => Number(i.perda_pct)))].sort((a, b) => a - b);
  const heatmapRevocacao = graficoHeatmap({
    linhas: regras, colunas: niveisPerda.map((p) => p + "%"),
    valor: (regra, coluna) => {
      const perda = Number(coluna.replace("%", ""));
      const linha = matriz.itens.find((i) => i.regra === regra && Number(i.perda_pct) === perda);
      return linha ? Number(linha.revocacao) : null;
    },
    rotuloCelula: (regra, coluna) => {
      const perda = Number(coluna.replace("%", ""));
      const linha = matriz.itens.find((i) => i.regra === regra && Number(i.perda_pct) === perda);
      return linha ? Number(linha.revocacao).toFixed(2) : "—";
    },
  });

  main.innerHTML = `
    <h1>Diagnóstico — matriz de confusão (D1) e serviços (D2)</h1>
    <div class="subtitulo">Cada célula soma sessões de todas as capturas-base relevantes à regra, no nível de perda indicado. n por regra/perda = ${matriz.itens[0] ? matriz.itens[0].n_sessoes : "?"} sessões.</div>
    <div class="painel">
      <h2>Revocação — todas as regras × todos os níveis de perda</h2>
      <div class="como-ler">Como ler: verde = revocação alta (perto de 1.0), vermelho = revocação baixa (perto de 0.0). Cada célula é a mesma métrica da tabela detalhada abaixo, aqui lado a lado para comparar regras entre si.</div>
      ${heatmapRevocacao}
      <div class="fonte">Fonte: 02_dados_analisados/D1_matriz_confusao.csv</div>
    </div>
    <div class="painel">
      <h2>Regra de diagnóstico (detalhe)</h2>
      <div class="barra-filtros">
        <select id="seletor-regra">${regras.map((r) => `<option value="${r}">${r}</option>`).join("")}</select>
      </div>
      <div class="grade-duas-colunas">
        <div><div id="grafico-revocacao"></div>
          <div class="legenda-grafico"><span><i class="ponto" style="background:#3ddc97"></i>revocação (barra de erro = IC95% por bootstrap agrupado por base)</span></div>
        </div>
        <div><div id="grafico-precisao"></div>
          <div class="legenda-grafico"><span><i class="ponto" style="background:#5b9dff"></i>precisão (barra de erro = IC95% de Wilson)</span></div>
        </div>
      </div>
      <h2 style="margin-top:20px">Matriz de confusão, proporcional, por nível de perda</h2>
      <div id="grafico-matriz"></div>
      <div class="legenda-grafico">
        <span><i class="ponto" style="background:#3ddc97"></i>VP</span>
        <span><i class="ponto" style="background:#ef5f6e"></i>FP</span>
        <span><i class="ponto" style="background:#e8c547"></i>FN</span>
        <span><i class="ponto" style="background:#2a3142"></i>VN</span>
      </div>
      <table class="tabela-dados" style="margin-top:16px">
        <thead><tr><th>Perda</th><th>VP</th><th>FP</th><th>FN</th><th>VN</th><th>Precisão</th><th>Revocação</th><th>F1</th><th>MCC</th></tr></thead>
        <tbody id="tabela-matriz-corpo"></tbody>
      </table>
      <div class="fonte">Fonte: 02_dados_analisados/D1_matriz_confusao.csv — ver .contexto.md para a fórmula.</div>
    </div>
    <div class="painel">
      <h2>H2 — diferença de revocação pareada (20% vs 0% de perda, por captura-base)</h2>
      <div class="como-ler">Como ler: "queda significativa" = o IC95% da diferença (por bootstrap) não inclui zero. Isso é evidência de diferença, não prova de causa única.</div>
      <div class="tabela-rolavel"><table class="tabela-dados">
        <thead><tr><th>Regra</th><th>N bases pareadas</th><th>Δ revocação</th><th>IC95%</th><th></th></tr></thead>
        <tbody>${linhasH2}</tbody>
      </table></div>
      <div class="fonte">Fonte: 02_dados_analisados/D1_diferenca_perda_h2.csv</div>
    </div>
    <div class="painel">
      <h2>D2 — detecção de serviços (SSH desatualizado, TLS obsoleto)</h2>
      <div class="como-ler">Como ler: "n_falha_ambiente" são casos que não puderam ser medidos (ver LIM-001/LIM-002) — não contam no denominador da taxa de detecção.</div>
      <div class="tabela-rolavel"><table class="tabela-dados">
        <thead><tr><th>Serviço</th><th>Classe</th><th>N avaliado</th><th>N falha ambiente</th><th>N detectado</th><th>Taxa</th><th>IC95% (Wilson)</th></tr></thead>
        <tbody>${linhasD2}</tbody>
      </table></div>
      <div class="fonte">Fonte: 02_dados_analisados/D2_deteccao_servicos.csv</div>
    </div>
  `;
  document.getElementById("seletor-regra").addEventListener("change", (evento) => {
    window.__estadoDiagnostico.regra = evento.target.value;
    montarGraficos();
  });
  montarGraficos();
}

// -- Página: concordância TShark (C) -----------------------------------------

async function renderizarConcordancia(main) {
  main.innerHTML = `<h1>Concordância com TShark (campanha C)</h1><div class="subtitulo">Carregando...</div>`;
  const [concordancia, porCampo] = await Promise.all([
    buscarJSON("/c/concordancia"), buscarJSON("/c/concordancia_campo"),
  ]);

  const itensValidos = concordancia.itens.filter((i) => i.familia !== "C10");
  const svgConcordancia = graficoBarras({
    titulo: "Concordância por família",
    maximoEixoY: 1.05,
    itens: itensValidos.map((i) => ({
      rotulo: i.familia,
      valor: i.concordancia.startsWith("indefinido") ? 0 : Number(i.concordancia),
      icLo: i.concordancia_bootstrap_lo !== "" ? Number(i.concordancia_bootstrap_lo) : null,
      icHi: i.concordancia_bootstrap_hi !== "" ? Number(i.concordancia_bootstrap_hi) : null,
      cor: Number(i.concordancia) >= 0.99 ? "#3ddc97" : "#ef5f6e",
    })),
  });

  const linhasTabela = concordancia.itens.map((i) => `<tr onclick="location.hash='#/explorador?tabela=c_campos&familia=${i.familia}'">
    <td>${i.familia}</td><td>${i.n_capturas}</td><td>${i.n_capturas_falha}</td>
    <td>${i.campos_concordantes_total}/${i.campos_comparados_total}</td>
    <td>${i.concordancia.startsWith("indefinido") ? i.concordancia : (Number(i.concordancia) * 100).toFixed(4) + "%"}</td>
    <td>${i.concordancia_bootstrap_lo !== "" ? `[${(Number(i.concordancia_bootstrap_lo) * 100).toFixed(2)}%, ${(Number(i.concordancia_bootstrap_hi) * 100).toFixed(2)}%]` : "—"}</td>
    <td>${i.determinismo_taxa !== "" ? (Number(i.determinismo_taxa) * 100).toFixed(0) + "%" : "—"}</td>
  </tr>`).join("");

  const familiasComCampo = [...new Set(porCampo.itens.map((i) => i.familia))];
  const camposPorFamilia = {};
  for (const item of porCampo.itens) {
    (camposPorFamilia[item.familia] = camposPorFamilia[item.familia] || []).push(item.campo);
  }
  const heatmapCampo = graficoHeatmap({
    linhas: familiasComCampo,
    colunas: [...new Set(porCampo.itens.map((i) => i.campo))],
    largura: 760, margemEsquerda: 60,
    valor: (familia, campo) => {
      const item = porCampo.itens.find((i) => i.familia === familia && i.campo === campo);
      if (!item) return null;
      return item.concordancia.startsWith("indefinido") ? null : Number(item.concordancia);
    },
    rotuloCelula: (familia, campo) => {
      const item = porCampo.itens.find((i) => i.familia === familia && i.campo === campo);
      if (!item) return "";
      return item.concordancia.startsWith("indefinido") ? "—" : (Number(item.concordancia) * 100).toFixed(1);
    },
  });

  main.innerHTML = `
    <h1>Concordância com TShark (campanha C)</h1>
    <div class="subtitulo">H1: NEXUS concorda com TShark nos campos que ambos decodificam. Critério de aceitação: limite inferior do IC95% ≥ 99% (X_CONCORDANCIA). C10 mede só robustez (ausência de exceção), não concordância — fica fora de H1.</div>
    <div class="painel">
      <h2>Concordância por família</h2>
      <div class="como-ler">Como ler: a barra de erro é o IC95% por bootstrap agrupado por CAPTURA (a unidade real de independência) — mais conservador e mais correto que tratar cada campo como independente. Clique numa linha da tabela para ver as divergências individuais no explorador.</div>
      <div id="grafico-concordancia">${svgConcordancia}</div>
      <div class="tabela-rolavel"><table class="tabela-dados" style="margin-top:18px">
        <thead><tr><th>Família</th><th>N capturas ok</th><th>N falhas</th><th>Campos concord./comparados</th><th>Concordância</th><th>IC95% (bootstrap)</th><th>Determinismo</th></tr></thead>
        <tbody>${linhasTabela}</tbody>
      </table></div>
      <div class="fonte">Fonte: 02_dados_analisados/C_concordancia_familia.csv · divergências individuais: 01_dados_brutos/C_confiabilidade/C_campos.csv</div>
    </div>
    <div class="painel">
      <h2>Heatmap de concordância — protocolo × campo</h2>
      <div class="como-ler">Como ler: cada célula é a fração de comparações em que o NEXUS concordou com o TShark para aquele campo específico daquela família. Células cinza = campo não se aplica a essa família. Percentuais (não proporção 0-1) dentro da célula.</div>
      ${familiasComCampo.length ? heatmapCampo : '<div class="aviso-dados-insuficientes">Ainda sem dados de concordância por campo — rode ferramentas/analisar_c_campo.py.</div>'}
      <div class="fonte">Fonte: 02_dados_analisados/C_concordancia_campo.csv</div>
    </div>
  `;
}

// -- Páginas M/V: sem dados oficiais ainda ------------------------------------

function renderizarSemDados(main, titulo, campanha, descricaoMetricas, graficosPlanejados, arquivoEsperado) {
  const listaGraficos = (graficosPlanejados || []).map((g) => `<li><b>${g.nome}</b> (${g.tipo}) — ${g.descricao}</li>`).join("");
  main.innerHTML = `
    <h1>${titulo}</h1>
    <div class="subtitulo">Campanha ${campanha} — ${descricaoMetricas}</div>
    <div class="aviso-dados-insuficientes">
      <b>Sem dados oficiais ainda.</b> As ferramentas de geração e execução desta campanha já estão prontas
      e testadas (ver DIARIO.md/ESTADO.md em experimentos/campanha-400/), mas nenhum dos 400 testes oficiais
      foi rodado. Por isso esta página não mostra nenhum gráfico — mostrar um gráfico vazio, zerado ou
      estimado aqui seria inventar dado, o que o protocolo da campanha proíbe explicitamente.
      ${listaGraficos ? `<br><br><b>Gráficos que esta página mostrará assim que houver dado:</b><ul>${listaGraficos}</ul>` : ""}
      Assim que <code>01_dados_brutos/${arquivoEsperado}</code>
      existir com linhas reais, esta página passa a mostrar os gráficos automaticamente — os componentes
      de gráfico (graficoMultiLinha, graficoBoxplot) já estão prontos em
      <code>plataforma/frontend/graficos.js</code>, só falta o dado.
    </div>
  `;
}

// -- Página: explorador de dados ----------------------------------------------

const TABELAS_EXPLORADOR = {
  d1: { rotulo: "D1 — capturas de tráfego (resumo)", colunas: ["id_teste", "status", "vp", "fp", "fn", "vn", "precisao", "revocacao"] },
  d1_pares: { rotulo: "D1 — pares sessão×regra (detalhe)", colunas: ["id_teste", "indice_base", "numero_sessao", "regra", "ocorreu", "observavel", "detectado"] },
  d2: { rotulo: "D2 — serviços SSH/TLS", colunas: ["id_teste", "servico", "classe", "status", "ocorreu", "detectado"] },
  c: { rotulo: "C — confiabilidade (resumo por captura)", colunas: ["id_teste", "familia", "status", "campos_comparados", "campos_concordantes", "determinismo_ok"] },
  c_campos: { rotulo: "C — divergências campo a campo", colunas: ["id_teste", "familia", "campo", "valor_tshark", "valor_nexus", "causa"] },
  m: { rotulo: "M — memória (sem dados ainda)", colunas: ["id_teste", "status"] },
  v: { rotulo: "V — throughput (sem dados ainda)", colunas: ["id_teste", "status"] },
};

async function renderizarExplorador(main, parametros) {
  const tabelaAtual = parametros.get("tabela") || "d1";
  const pagina = Number(parametros.get("pagina") || "1");
  const busca = parametros.get("busca") || "";
  const familia = parametros.get("familia") || "";

  main.innerHTML = `<h1>Explorador de dados brutos</h1><div class="subtitulo">Carregando...</div>`;

  let url = `/dados?tabela=${tabelaAtual}&pagina=${pagina}&tamanho_pagina=50`;
  if (busca) url += `&busca=${encodeURIComponent(busca)}`;
  if (familia) url += `&familia=${encodeURIComponent(familia)}`;
  const resultado = await buscarJSON(url);
  const definicao = TABELAS_EXPLORADOR[tabelaAtual] || { rotulo: tabelaAtual, colunas: [] };
  const colunas = resultado.itens[0] ? Object.keys(resultado.itens[0]) : definicao.colunas;

  const opcoesTabela = Object.entries(TABELAS_EXPLORADOR)
    .map(([chave, def]) => `<option value="${chave}" ${chave === tabelaAtual ? "selected" : ""}>${def.rotulo}</option>`).join("");

  const linhas = resultado.itens.map((linha) => {
    const idTeste = linha.id_teste || "";
    return `<tr onclick="abrirRegistro('${tabelaAtual}', '${idTeste}')">` +
      colunas.map((c) => `<td>${linha[c] !== undefined ? linha[c] : ""}</td>`).join("") + `</tr>`;
  }).join("");

  main.innerHTML = `
    <h1>Explorador de dados brutos</h1>
    <div class="subtitulo">Leitura direta de 01_dados_brutos — cada linha aqui é rastreável até o arquivo de origem. Clique numa linha para ver o registro completo.</div>
    <div class="painel">
      <div class="barra-filtros">
        <select id="seletor-tabela">${opcoesTabela}</select>
        <input id="campo-busca" type="text" placeholder="buscar em qualquer coluna..." value="${busca}">
        ${tabelaAtual === "c_campos" ? `<input id="campo-familia" type="text" placeholder="filtrar família (ex.: C06)" value="${familia}">` : ""}
      </div>
      <div class="tabela-rolavel"><table class="tabela-dados">
        <thead><tr>${colunas.map((c) => `<th>${c}</th>`).join("")}</tr></thead>
        <tbody>${linhas || `<tr><td colspan="${colunas.length || 1}" style="color:#8993a8">sem linhas para estes filtros / esta campanha ainda não tem coleta oficial</td></tr>`}</tbody>
      </table></div>
      <div class="paginacao">
        <button ${pagina <= 1 ? "disabled" : ""} onclick="mudarPagina(${pagina - 1})">‹ anterior</button>
        <span>página ${resultado.pagina} de ${resultado.total_paginas} (${resultado.total} linhas)</span>
        <button ${pagina >= resultado.total_paginas ? "disabled" : ""} onclick="mudarPagina(${pagina + 1})">próxima ›</button>
      </div>
    </div>
  `;

  document.getElementById("seletor-tabela").addEventListener("change", (e) => {
    location.hash = `#/explorador?tabela=${e.target.value}`;
  });
  document.getElementById("campo-busca").addEventListener("change", (e) => {
    const p = new URLSearchParams(parametros);
    p.set("tabela", tabelaAtual); p.set("busca", e.target.value); p.set("pagina", "1");
    location.hash = `#/explorador?${p.toString()}`;
  });
  const campoFamilia = document.getElementById("campo-familia");
  if (campoFamilia) {
    campoFamilia.addEventListener("change", (e) => {
      const p = new URLSearchParams(parametros);
      p.set("tabela", tabelaAtual); p.set("familia", e.target.value); p.set("pagina", "1");
      location.hash = `#/explorador?${p.toString()}`;
    });
  }
}

window.mudarPagina = function (novaPagina) {
  const p = new URLSearchParams(location.hash.split("?")[1] || "");
  p.set("pagina", String(novaPagina));
  location.hash = `#/explorador?${p.toString()}`;
};

window.abrirRegistro = async function (tabela, idTeste) {
  if (!idTeste) return;
  const resultado = await buscarJSON(`/dados_registro?tabela=${tabela}&id_teste=${encodeURIComponent(idTeste)}`);
  const fundo = document.createElement("div");
  fundo.className = "modal-fundo";
  fundo.innerHTML = `<div class="modal-caixa">
    <span class="modal-fechar" onclick="this.closest('.modal-fundo').remove()">✕</span>
    <h2>${idTeste} <span style="color:#8993a8;font-weight:400">(${tabela})</span></h2>
    <pre>${JSON.stringify(resultado.itens, null, 1).replace(/</g, "&lt;")}</pre>
  </div>`;
  fundo.addEventListener("click", (e) => { if (e.target === fundo) fundo.remove(); });
  document.body.appendChild(fundo);
};

// -- Página: bugs e limitações -------------------------------------------------

async function renderizarBugs(main) {
  main.innerHTML = `<h1>Bugs e limitações</h1>
    <div class="subtitulo">Lista estática, lida dos documentos de 04_bugs_e_limitacoes/ no momento da construção desta página — para a lista sempre atualizada, ver a pasta diretamente.</div>
    <div class="painel">
      <h2>Limitações confirmadas</h2>
      <div class="tabela-rolavel"><table class="tabela-dados">
        <thead><tr><th>ID</th><th>Título</th><th>Gravidade</th></tr></thead>
        <tbody>
          <tr><td>LIM-001</td><td>OpenSSL local não negocia TLS 1.0/1.1 (bloqueia parte de D2)</td><td>${pastilha("média", "alerta")}</td></tr>
          <tr><td>LIM-002</td><td>ALPN negociado não observável em TLS 1.3 por captura passiva (C06)</td><td>${pastilha("baixa", "neutro")}</td></tr>
        </tbody>
      </table></div>
      <div class="fonte">Fonte: experimentos/campanha-400/04_bugs_e_limitacoes/limitacoes/</div>
    </div>
    <div class="painel">
      <h2>Achados reais no NEXUS (não no script de teste)</h2>
      <div class="tabela-rolavel"><table class="tabela-dados">
        <thead><tr><th>Onde</th><th>Descrição</th></tr></thead>
        <tbody>
          <tr><td>vuln/checks.py, assessment/security.py</td><td>check_outdated_ssh/check_old_ssh_version nunca disparam — evidência de banner tem prefixo que quebra o startswith() — confirmado empiricamente em D2 (0/20 revocação)</td></tr>
          <tr><td>diagnóstico TCP</td><td>perda na captura cria falso positivo também em tcp.connection_refused, não só nas 3 regras já documentadas — ver D1</td></tr>
        </tbody>
      </table></div>
    </div>
    <div class="aviso-dados-insuficientes">Nove desvios de ferramenta (DESVIO-001 a DESVIO-009) foram encontrados e corrigidos nos MEUS scripts de teste, não no NEXUS — detalhados em DIARIO.md.</div>
  `;
}

// -- roteador -------------------------------------------------------------------

const ROTAS = {
  "visao-geral": renderizarVisaoGeral,
  "diagnostico": renderizarDiagnostico,
  "concordancia": renderizarConcordancia,
  "memoria": (main) => renderizarSemDados(main, "Memória (M1 + M2)", "Memória",
    "RSS ao longo do tempo, pico por cenário, crescimento em captura prolongada", [
      { nome: "Evolução de memória temporal", tipo: "multi-linha",
        descricao: "RSS ao longo do tempo, uma linha por cenário/taxa — até onde sobe, se estabiliza ou cresce sem limite." },
      { nome: "Pico de memória por cenário", tipo: "barras",
        descricao: "rss_pico_mib de M1/M2, comparando tamanho de captura e taxa ao vivo." },
    ], "M_memoria/M.csv"),
  "throughput": (main) => renderizarSemDados(main, "Throughput × taxa de entrada (V)", "Velocidade",
    "taxa enviada/capturada/processada, pacotes descartados, ponto de saturação", [
      { nome: "Throughput × taxa de entrada", tipo: "multi-linha",
        descricao: "pacotes enviados, capturados, analisados e descartados (loss.queue + kernel) por taxa alvo — mostra onde a fila satura." },
    ], "V_velocidade_live/V.csv"),
  "latencia": (main) => renderizarSemDados(main, "Distribuição de latência (V)", "Velocidade",
    "latência de fila e de processamento: média, p50, p99, máximo, por cenário", [
      { nome: "Distribuição de latência", tipo: "boxplot + pontos individuais",
        descricao: "latencia_fila_s / latencia_processamento_s por taxa e perfil (udp/tcp_http) — mediana, dispersão e outliers lado a lado." },
    ], "V_velocidade_live/V.csv"),
  "escalabilidade": (main) => renderizarSemDados(main, "Curvas de escalabilidade (M + V)", "Memória + Velocidade",
    "throughput, memória, latência e descartes em função da carga, na mesma escala de taxa", [
      { nome: "Escalabilidade", tipo: "multi-linha (eixo X = taxa alvo)",
        descricao: "throughput, RSS e latência p99 sobrepostos contra a mesma taxa de entrada — para ver se o gargalo é CPU (throughput satura), memória (RSS cresce) ou fila (latência explode) primeiro." },
    ], "V_velocidade_live/V.csv e M_memoria/M.csv"),
  "explorador": renderizarExplorador,
  "bugs": renderizarBugs,
};

async function rotear() {
  const hash = location.hash.replace(/^#\//, "") || "visao-geral";
  const [caminho, querystring] = hash.split("?");
  const parametros = new URLSearchParams(querystring || "");
  const funcao = ROTAS[caminho] || ROTAS["visao-geral"];
  montarBarraLateral(caminho);
  const main = document.querySelector("main");
  try {
    await funcao(main, parametros);
  } catch (erro) {
    main.innerHTML = `<div class="aviso-dados-insuficientes"><b>Erro ao carregar esta página:</b> ${erro.message}</div>`;
    console.error(erro);
  }
}

window.addEventListener("hashchange", rotear);
window.addEventListener("DOMContentLoaded", rotear);
