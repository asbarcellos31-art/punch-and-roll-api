// Virada de preços 2027 — usada por portal, matrícula e admin.
// Os preços escritos nas páginas são os de abertura (2026); o reajuste entra sozinho na data abaixo.
(function (g) {
  const VIRADA = '2027-01-01';        // 1º dia da tabela nova
  const GARANTIA_ATE = '2027-06-30';  // último vencimento com preço antigo no mensal
  const REAJUSTE = 20;                // R$ por mês, em todos os planos
  const MENSAIS_NOVOS = [159, 199, 269, 329].map(v => v + REAJUSTE); // cadastro no mensal com um destes = já paga 2027

  // Data (AAAA-MM-DD) no horário de Brasília, seja qual for o fuso do aparelho
  function diaBR(d) {
    return new Intl.DateTimeFormat('en-CA', {
      timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit',
    }).format(d || new Date());
  }
  // Campo que é só data (vencimento, início, pagamento): não converte fuso
  const soData = v => (v ? String(v).slice(0, 10) : '');
  // Campo com hora (criado_em): converte para Brasília
  function dataHoraBR(v) {
    if (!v) return '';
    if (/^\d{4}-\d{2}-\d{2}$/.test(v)) return v; // só data: não converte
    const d = new Date(v);
    return isNaN(d) ? soData(v) : diaBR(d);
  }

  const tabelaNova = hoje => (hoje || diaBR()) >= VIRADA;
  const precoTabela = (base, hoje) => base + (tabelaNova(hoje) ? REAJUSTE : 0);

  // Já era aluno antes da virada?
  function jaEraAluno(aluno, pagamentos) {
    const desde = dataHoraBR(aluno.criado_em) || soData(aluno.inicio);
    if (desde) return desde < VIRADA;
    return (pagamentos || []).some(p =>
      p.status === 'pago' && soData(p.data_pagamento) && soData(p.data_pagamento) < VIRADA);
  }

  // Mensal garantido: já era aluno, está no mensal, paga até o dia do vencimento
  // e esse vencimento é até 30/06/2027. Um dia de atraso já usa a tabela nova.
  // ATENÇÃO: isto só olha o vencimento atual. Perder o preço de vez depende do servidor.
  function mensalGarantido(aluno, pagamentos, hoje) {
    if (!aluno) return false;
    hoje = hoje || diaBR();
    const venc = soData(aluno.venc || aluno.vencimento);
    if (!venc || venc > GARANTIA_ATE || hoje > venc) return false;
    if (!/^\s*mensal/i.test(aluno.plano || '')) return false;
    if (MENSAIS_NOVOS.includes(parseFloat(aluno.valor))) return false; // já perdeu o preço antigo
    return jaEraAluno(aluno, pagamentos);
  }

  // Preço de um plano para um aluno (plano.valor = preço de abertura)
  function precoAluno(plano, aluno, pagamentos, hoje) {
    if (plano.meses === 1 && mensalGarantido(aluno, pagamentos, hoje)) return plano.valor;
    return precoTabela(plano.valor, hoje);
  }

  // Valor do aluno ao registrar um pagamento no admin (data = dia do pagamento).
  // Só mexe no mensal que ainda está com o preço de abertura; valores especiais e planos longos ficam iguais.
  function valorNoPagamento(plano, aluno, data) {
    const atual = parseFloat(aluno.valor) || 0;
    if (!plano || plano.meses !== 1 || !tabelaNova(data)) return aluno.valor;
    const base = plano.base === undefined ? plano.valor : plano.base;
    if (atual !== base || mensalGarantido(aluno, [], data)) return aluno.valor;
    return base + REAJUSTE;
  }

  // Atualiza uma tabela inteira (objetos/listas aninhados). Pode rodar várias vezes.
  function aplicarTabela(no, hoje) {
    if (Array.isArray(no)) no.forEach(x => aplicarTabela(x, hoje));
    else if (no && typeof no === 'object') {
      if (typeof no.valor === 'number' && no.meses) {
        if (no.base === undefined) no.base = no.valor;
        no.valor = precoTabela(no.base, hoje);
      } else Object.values(no).forEach(x => aplicarTabela(x, hoje));
    }
    return no;
  }

  g.PRPrecos = { VIRADA, GARANTIA_ATE, REAJUSTE, diaBR, tabelaNova, precoTabela, mensalGarantido, precoAluno, valorNoPagamento, aplicarTabela };
})(typeof window !== 'undefined' ? window : globalThis);
