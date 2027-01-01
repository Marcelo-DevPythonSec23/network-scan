// Gráficos em SVG puro (sem biblioteca externa) — barras verticais,
// barras horizontais e pontos com barra de erro (IC). Cada função
// devolve uma string SVG pronta para inserir via innerHTML.

const CORES = ["#5b9dff", "#3ddc97", "#e8c547", "#ef5f6e", "#9d7bff", "#4fd1d9", "#ff9f5b"];

function escaparTexto(texto) {
  return String(texto).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// Barras verticais agrupadas, com eixo Y rotulado e barra de erro opcional
// (ic_lo/ic_hi por item). `itens`: [{rotulo, valor, icLo, icHi, cor}]
function graficoBarras({ itens, altura = 220, largura = 640, unidade = "", titulo = "", maximoEixoY = null }) {
  const margemEsquerda = 46, margemBaixo = 54, margemTopo = 14, margemDireita = 14;
  const areaLargura = largura - margemEsquerda - margemDireita;
  const areaAltura = altura - margemTopo - margemBaixo;
  const maximo = maximoEixoY ?? Math.max(1e-9, ...itens.map((i) => Math.max(i.valor, i.icHi || 0)));
  const passoBarra = areaLargura / itens.length;
  const larguraBarra = Math.min(46, passoBarra * 0.6);

  const escalaY = (v) => areaAltura - (v / maximo) * areaAltura;

  let svg = `<svg viewBox="0 0 ${largura} ${altura}" class="grafico-svg" role="img" aria-label="${escaparTexto(titulo)}">`;
  // linhas de grade horizontais
  for (let fracao = 0; fracao <= 1.001; fracao += 0.25) {
    const y = margemTopo + areaAltura * (1 - fracao);
    svg += `<line x1="${margemEsquerda}" y1="${y}" x2="${largura - margemDireita}" y2="${y}" stroke="#1d2433" stroke-width="1"/>`;
    svg += `<text x="${margemEsquerda - 8}" y="${y + 3}" fill="#8993a8" font-size="9.5" text-anchor="end" font-family="monospace">${(maximo * fracao).toFixed(maximo <= 1.5 ? 2 : 0)}${unidade}</text>`;
  }
  itens.forEach((item, indice) => {
    const cor = item.cor || CORES[indice % CORES.length];
    const xCentro = margemEsquerda + passoBarra * (indice + 0.5);
    const x = xCentro - larguraBarra / 2;
    const yTopo = margemTopo + escalaY(item.valor);
    const alturaBarra = areaAltura - escalaY(item.valor);
    svg += `<rect x="${x}" y="${yTopo}" width="${larguraBarra}" height="${Math.max(0, alturaBarra)}" fill="${cor}" rx="2">`;
    svg += `<title>${escaparTexto(item.rotulo)}: ${item.valor}${unidade}</title></rect>`;
    if (item.icLo !== undefined && item.icHi !== undefined && item.icLo !== null) {
      const yLo = margemTopo + escalaY(item.icLo);
      const yHi = margemTopo + escalaY(item.icHi);
      svg += `<line x1="${xCentro}" y1="${yLo}" x2="${xCentro}" y2="${yHi}" stroke="#fff" stroke-width="1.5" opacity="0.8"/>`;
      svg += `<line x1="${xCentro - 5}" y1="${yHi}" x2="${xCentro + 5}" y2="${yHi}" stroke="#fff" stroke-width="1.5" opacity="0.8"/>`;
      svg += `<line x1="${xCentro - 5}" y1="${yLo}" x2="${xCentro + 5}" y2="${yLo}" stroke="#fff" stroke-width="1.5" opacity="0.8"/>`;
    }
    svg += `<text x="${xCentro}" y="${altura - margemBaixo + 16}" fill="#8993a8" font-size="10" text-anchor="middle" font-family="monospace">${escaparTexto(item.rotulo)}</text>`;
    svg += `<text x="${xCentro}" y="${yTopo - 5}" fill="#d7dce5" font-size="10" text-anchor="middle" font-family="monospace">${typeof item.valor === "number" ? item.valor.toFixed(item.valor < 1.5 ? 3 : 0) : item.valor}</text>`;
  });
  svg += `</svg>`;
  return svg;
}

// Barras horizontais empilhadas (0 a 1), para matriz de confusão
// proporcional: `itens`: [{rotulo, vp, fp, fn, vn}]
function graficoBarrasEmpilhadas({ itens, largura = 640, alturaLinha = 26 }) {
  const margemEsquerda = 150, margemDireita = 90;
  const areaLargura = largura - margemEsquerda - margemDireita;
  const altura = itens.length * (alturaLinha + 8) + 20;
  const cores = { vp: "#3ddc97", fp: "#ef5f6e", fn: "#e8c547", vn: "#2a3142" };

  let svg = `<svg viewBox="0 0 ${largura} ${altura}" class="grafico-svg">`;
  itens.forEach((item, indice) => {
    const total = item.vp + item.fp + item.fn + item.vn;
    const y = 10 + indice * (alturaLinha + 8);
    svg += `<text x="${margemEsquerda - 10}" y="${y + alturaLinha / 2 + 4}" fill="#d7dce5" font-size="10.5" text-anchor="end" font-family="monospace">${escaparTexto(item.rotulo)}</text>`;
    let xAtual = margemEsquerda;
    ["vp", "fp", "fn", "vn"].forEach((chave) => {
      const valor = item[chave];
      const larguraSegmento = total > 0 ? (valor / total) * areaLargura : 0;
      if (valor > 0) {
        svg += `<rect x="${xAtual}" y="${y}" width="${larguraSegmento}" height="${alturaLinha}" fill="${cores[chave]}">`;
        svg += `<title>${chave.toUpperCase()}: ${valor}</title></rect>`;
      }
      xAtual += larguraSegmento;
    });
    svg += `<text x="${margemEsquerda + areaLargura + 10}" y="${y + alturaLinha / 2 + 4}" fill="#8993a8" font-size="10" font-family="monospace">n=${total}</text>`;
  });
  svg += `</svg>`;
  return svg;
}

// Linha simples (série temporal) com eixo X/Y rotulados.
function graficoLinha({ pontos, largura = 640, altura = 220, corLinha = "#5b9dff", unidadeY = "" }) {
  const margemEsquerda = 50, margemBaixo = 34, margemTopo = 14, margemDireita = 14;
  const areaLargura = largura - margemEsquerda - margemDireita;
  const areaAltura = altura - margemTopo - margemBaixo;
  if (pontos.length === 0) return `<svg viewBox="0 0 ${largura} ${altura}"></svg>`;
  const xs = pontos.map((p) => p.x), ys = pontos.map((p) => p.y);
  const xMin = Math.min(...xs), xMax = Math.max(...xs, xMin + 1e-9);
  const yMax = Math.max(...ys, 1e-9), yMin = Math.min(0, ...ys);
  const escalaX = (x) => margemEsquerda + ((x - xMin) / (xMax - xMin)) * areaLargura;
  const escalaY = (y) => margemTopo + areaAltura - ((y - yMin) / (yMax - yMin)) * areaAltura;

  let svg = `<svg viewBox="0 0 ${largura} ${altura}" class="grafico-svg">`;
  for (let fracao = 0; fracao <= 1.001; fracao += 0.25) {
    const y = margemTopo + areaAltura * (1 - fracao);
    svg += `<line x1="${margemEsquerda}" y1="${y}" x2="${largura - margemDireita}" y2="${y}" stroke="#1d2433"/>`;
    svg += `<text x="${margemEsquerda - 6}" y="${y + 3}" fill="#8993a8" font-size="9" text-anchor="end" font-family="monospace">${(yMin + (yMax - yMin) * fracao).toFixed(1)}${unidadeY}</text>`;
  }
  const caminho = pontos.map((p, i) => `${i === 0 ? "M" : "L"}${escalaX(p.x)},${escalaY(p.y)}`).join(" ");
  svg += `<path d="${caminho}" fill="none" stroke="${corLinha}" stroke-width="2"/>`;
  pontos.forEach((p) => {
    svg += `<circle cx="${escalaX(p.x)}" cy="${escalaY(p.y)}" r="2.5" fill="${corLinha}"><title>${p.x}: ${p.y}${unidadeY}</title></circle>`;
  });
  svg += `</svg>`;
  return svg;
}

// Heatmap genérico: `linhas`/`colunas` são rótulos; `valor(linha, coluna)`
// devolve um número de 0 a 1 (ou null se não houver dado); `rotuloCelula`
// devolve o texto mostrado dentro da célula.
function graficoHeatmap({ linhas, colunas, valor, rotuloCelula, largura = 640, alturaCelula = 34,
  margemEsquerda = 150, corBaixo = [239, 95, 110], corAlto = [61, 220, 151] }) {
  const margemTopo = 50, margemDireita = 14;
  const larguraCelula = (largura - margemEsquerda - margemDireita) / colunas.length;
  const altura = margemTopo + linhas.length * alturaCelula + 10;

  function cor(v) {
    if (v === null || v === undefined) return "#1a1f2c";
    const t = Math.max(0, Math.min(1, v));
    const [r0, g0, b0] = corBaixo, [r1, g1, b1] = corAlto;
    const r = Math.round(r0 + (r1 - r0) * t), g = Math.round(g0 + (g1 - g0) * t), b = Math.round(b0 + (b1 - b0) * t);
    return `rgb(${r},${g},${b})`;
  }

  let svg = `<svg viewBox="0 0 ${largura} ${altura}" class="grafico-svg">`;
  colunas.forEach((coluna, j) => {
    const x = margemEsquerda + larguraCelula * (j + 0.5);
    svg += `<text x="${x}" y="${margemTopo - 10}" fill="#8993a8" font-size="9.5" text-anchor="middle" font-family="monospace" transform="rotate(-25 ${x} ${margemTopo - 10})">${escaparTexto(coluna)}</text>`;
  });
  linhas.forEach((linha, i) => {
    const y = margemTopo + i * alturaCelula;
    svg += `<text x="${margemEsquerda - 10}" y="${y + alturaCelula / 2 + 4}" fill="#d7dce5" font-size="10.5" text-anchor="end" font-family="monospace">${escaparTexto(linha)}</text>`;
    colunas.forEach((coluna, j) => {
      const x = margemEsquerda + larguraCelula * j;
      const v = valor(linha, coluna);
      const texto = rotuloCelula ? rotuloCelula(linha, coluna, v) : (v === null ? "—" : v.toFixed(2));
      svg += `<rect x="${x + 1}" y="${y + 1}" width="${larguraCelula - 2}" height="${alturaCelula - 2}" fill="${cor(v)}" rx="3"><title>${escaparTexto(linha)} × ${escaparTexto(coluna)}: ${texto}</title></rect>`;
      svg += `<text x="${x + larguraCelula / 2}" y="${y + alturaCelula / 2 + 4}" fill="#0b0e14" font-size="10.5" text-anchor="middle" font-family="monospace" font-weight="600">${texto}</text>`;
    });
  });
  svg += `</svg>`;
  return svg;
}

// Boxplot + pontos individuais (estilo "dotplot"), um por grupo.
// `grupos`: [{rotulo, valores: [n1, n2, ...]}]
function graficoBoxplot({ grupos, largura = 640, altura = 260, unidade = "" }) {
  const margemEsquerda = 55, margemBaixo = 40, margemTopo = 16, margemDireita = 14;
  const areaLargura = largura - margemEsquerda - margemDireita;
  const areaAltura = altura - margemTopo - margemBaixo;
  const todos = grupos.flatMap((g) => g.valores);
  if (todos.length === 0) return `<svg viewBox="0 0 ${largura} ${altura}"></svg>`;
  const maximo = Math.max(...todos), minimo = Math.min(0, ...todos);
  const escalaY = (v) => margemTopo + areaAltura - ((v - minimo) / (maximo - minimo || 1)) * areaAltura;
  const passo = areaLargura / grupos.length;

  function quantil(valoresOrdenados, q) {
    const pos = (valoresOrdenados.length - 1) * q;
    const base = Math.floor(pos), resto = pos - base;
    return valoresOrdenados[base + 1] !== undefined
      ? valoresOrdenados[base] + resto * (valoresOrdenados[base + 1] - valoresOrdenados[base])
      : valoresOrdenados[base];
  }

  let svg = `<svg viewBox="0 0 ${largura} ${altura}" class="grafico-svg">`;
  for (let fracao = 0; fracao <= 1.001; fracao += 0.25) {
    const y = margemTopo + areaAltura * (1 - fracao);
    svg += `<line x1="${margemEsquerda}" y1="${y}" x2="${largura - margemDireita}" y2="${y}" stroke="#1d2433"/>`;
    svg += `<text x="${margemEsquerda - 6}" y="${y + 3}" fill="#8993a8" font-size="9" text-anchor="end" font-family="monospace">${(minimo + (maximo - minimo) * fracao).toFixed(1)}${unidade}</text>`;
  }
  grupos.forEach((grupo, indice) => {
    const ordenados = [...grupo.valores].sort((a, b) => a - b);
    const q1 = quantil(ordenados, 0.25), mediana = quantil(ordenados, 0.5), q3 = quantil(ordenados, 0.75);
    const min = ordenados[0], max = ordenados[ordenados.length - 1];
    const xCentro = margemEsquerda + passo * (indice + 0.5);
    const larguraCaixa = Math.min(50, passo * 0.5);
    svg += `<line x1="${xCentro}" y1="${escalaY(min)}" x2="${xCentro}" y2="${escalaY(max)}" stroke="#8993a8" stroke-width="1.5"/>`;
    svg += `<rect x="${xCentro - larguraCaixa / 2}" y="${escalaY(q3)}" width="${larguraCaixa}" height="${Math.max(1, escalaY(q1) - escalaY(q3))}" fill="#3ddc9733" stroke="#3ddc97" stroke-width="1.5"/>`;
    svg += `<line x1="${xCentro - larguraCaixa / 2}" y1="${escalaY(mediana)}" x2="${xCentro + larguraCaixa / 2}" y2="${escalaY(mediana)}" stroke="#3ddc97" stroke-width="2"/>`;
    ordenados.forEach((v) => {
      const jitter = (Math.random() - 0.5) * larguraCaixa * 0.6;
      svg += `<circle cx="${xCentro + jitter}" cy="${escalaY(v)}" r="2" fill="#5b9dff" opacity="0.55"/>`;
    });
    svg += `<text x="${xCentro}" y="${altura - margemBaixo + 16}" fill="#8993a8" font-size="10" text-anchor="middle" font-family="monospace">${escaparTexto(grupo.rotulo)}</text>`;
    svg += `<text x="${xCentro}" y="${escalaY(max) - 6}" fill="#d7dce5" font-size="9" text-anchor="middle" font-family="monospace">n=${ordenados.length}</text>`;
  });
  svg += `</svg>`;
  return svg;
}

// Múltiplas séries de linha no mesmo eixo (para escalabilidade:
// throughput/memória/latência vs carga). `series`: [{rotulo, cor, pontos: [{x,y}]}]
function graficoMultiLinha({ series, largura = 640, altura = 260, unidadeY = "", eixoXLabel = "" }) {
  const margemEsquerda = 54, margemBaixo = 36, margemTopo = 16, margemDireita = 14;
  const areaLargura = largura - margemEsquerda - margemDireita;
  const areaAltura = altura - margemTopo - margemBaixo;
  const todosPontos = series.flatMap((s) => s.pontos);
  if (todosPontos.length === 0) return `<svg viewBox="0 0 ${largura} ${altura}"></svg>`;
  const xs = todosPontos.map((p) => p.x), ys = todosPontos.map((p) => p.y);
  const xMin = Math.min(...xs), xMax = Math.max(...xs, xMin + 1e-9);
  const yMax = Math.max(...ys, 1e-9), yMin = Math.min(0, ...ys);
  const escalaX = (x) => margemEsquerda + ((x - xMin) / (xMax - xMin)) * areaLargura;
  const escalaY = (y) => margemTopo + areaAltura - ((y - yMin) / (yMax - yMin)) * areaAltura;

  let svg = `<svg viewBox="0 0 ${largura} ${altura}" class="grafico-svg">`;
  for (let fracao = 0; fracao <= 1.001; fracao += 0.25) {
    const y = margemTopo + areaAltura * (1 - fracao);
    svg += `<line x1="${margemEsquerda}" y1="${y}" x2="${largura - margemDireita}" y2="${y}" stroke="#1d2433"/>`;
    svg += `<text x="${margemEsquerda - 6}" y="${y + 3}" fill="#8993a8" font-size="9" text-anchor="end" font-family="monospace">${(yMin + (yMax - yMin) * fracao).toFixed(1)}${unidadeY}</text>`;
  }
  series.forEach((serie) => {
    const caminho = serie.pontos.map((p, i) => `${i === 0 ? "M" : "L"}${escalaX(p.x)},${escalaY(p.y)}`).join(" ");
    svg += `<path d="${caminho}" fill="none" stroke="${serie.cor}" stroke-width="2"/>`;
    serie.pontos.forEach((p) => {
      svg += `<circle cx="${escalaX(p.x)}" cy="${escalaY(p.y)}" r="2.5" fill="${serie.cor}"><title>${serie.rotulo} @ ${p.x}${eixoXLabel}: ${p.y}${unidadeY}</title></circle>`;
    });
  });
  svg += `</svg>`;
  return svg;
}
