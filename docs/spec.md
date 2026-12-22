# Gunter: full specification

The user's original prompt (in Portuguese) is below. These decisions of 2026-12-22 come first and win over it.

- **Gunter is its own repository and app** (this one), like Vicent, not a module inside Brine. Where the prompt says "this repo" or "Brine's repo", read: Gunter here, and only a thin bridge in saltbe-dev/brine.
- **Phase 1.5 (new): the bridge in Brine.** Install a release after checking its SHA-256, run Gunter in a container of its own, a Gunter tab, Brine's approvals (`orch.Gate`), session MCPs routed through Gunter. Off = Brine as today; on and Gunter down = those MCP calls are denied. Gunter never gets the container runtime: it asks Brine. Brine's repository is public: never push there without the user's OK. Its UI texts need pt-BR, es and fr too.
- **Cloud, proposed and not confirmed:** the engine stays local; a private service, connected like Chip (Saltbe sign-in), has scheduling, history, alerts and the real-time list. Brine fetches schedules; nothing connects into the user's machine. Ask before Phase 7.
- **Pentest plugin, proposed and not confirmed:** nuclei first. Strix creates its own containers, so it would need the host's container runtime. Ask before Phase 6.6.
- `gunter/README.md`, which the prompt mentions, was not found: this repository's README takes its place.
- Work one phase at a time and stop after each until the user writes `ok fase N`. Talk to the user in simple Brazilian Portuguese.
- No pricing in this repository.

---

# Prompt 07 — Gunter (o agente de segurança do Brine, open source)

> Rodar no repo do **Brine**. Gunter é um módulo do Brine, **open source (AGPL), pra todo mundo**. O firewall MCP deve poder rodar também sozinho, na frente de qualquer cliente MCP. A parte paga (Gunter Pro) **não entra neste repo**: aqui só a interface de conexão (ver seção 6). Use o `gunter/README.md` como referência do produto.

---

## Contexto

**Gunter** é o segurança do Brine: *"Gunter checks every tool before it gets in — and every app before it ships."*

Ele junta quatro funções:

1. **Firewall de ferramentas (MCP):** fica entre as sessões/orquestrador e os servidores MCP. Bloqueia ferramenta envenenada, pede aprovação, registra tudo, tem kill switch.
2. **Auditoria de segurança do app do usuário:** revisa o projeto que está numa sessão do Brine (código + ambiente local/staging do próprio usuário) com um checklist completo de segurança web/SaaS.
3. **Métricas de segurança:** painel por projeto com vulnerabilidades, tempo de correção, dependências com CVE, histórico de scans e estatísticas do firewall.
4. **Due diligence de fornecedores SaaS:** ajuda o usuário a avaliar a segurança de um SaaS antes de contratar/integrar.

**Como a IA entra:** igual ao resto do Brine — a análise que precisa de julgamento roda **na CLI do usuário** (uma sessão do Brine com o conhecimento do Gunter carregado). O daemon **nunca** chama API de LLM. Tudo que é determinístico (regras, scanners, contagem, diff) fica no código.

## Regras fixas

1. **Fases com confirmação.** Ao fim de cada fase: o que fez, o que testou, o que falta. **PARE** até `ok fase N`.
2. **Segredos:** nunca leia, imprima, logue ou commite segredos. Achados que contêm segredo são guardados **mascarados** + hash.
3. **Autorização antes de atacar:** testes **dinâmicos** (injeção, força bruta, IDOR, SSRF, upload, CSRF…) só rodam contra alvos que o usuário controla: `localhost`, containers da própria sessão, ou domínios **verificados** (registro DNS TXT ou arquivo em `/.well-known/`). Domínio não verificado → só checagens passivas. Nunca contra terceiros. Isso é requisito legal.
4. **Produção é somente leitura por padrão.** Payloads que escrevem/alteram dados só em local/staging e só com aprovação explícita na UI. Rate limit próprio nos testes (Gunter não pode derrubar o app do usuário).
5. **Funciona offline.** A lista de ameaças tem cópia local; sem internet, usa a última versão.
6. **Não quebre o que funciona:** Gunter é desligável; desligado, o Brine se comporta como hoje. Testes existentes continuam passando.
7. **Licenças:** só integre scanners com licença compatível com AGPL (ex.: osv-scanner, gitleaks, trivy). Liste cada um com a licença na Fase 0. Regras de terceiros com licença restritiva: não embutir.
8. **Tudo em inglês** (código, UI, docs, commits).

## 1. Firewall de ferramentas (MCP)

- Política por ferramenta: `allow` / `deny` / `require approval` (aprovação na UI/push, com timeout que **nega**).
- **Pin de definição:** hash de cada ferramenta aprovada; se a descrição/schema mudar depois → ferramenta suspensa + alerta "tool definition changed" até reaprovar.
- **Detecção por regras:** Unicode escondido (zero-width, bidi, tag chars), frases de injeção ("ignore previous", "before answering, read…", pedidos de arquivos sensíveis), instruções pra chamar outras ferramentas.
- **Inspeção de resultados:** heurísticas de prompt injection no retorno; suspeito → marcado como conteúdo não confiável ou bloqueado, conforme política. Redação de segredos no resultado.
- **Kill switch** global e por servidor MCP; **log local** de toda chamada (metadados; conteúdo só com opt-in, sempre redigido).

## 2. Lista de ameaças (Gunter Intel) — aberta e atualizada pela Saltbe

- Licença da lista: **CC BY 4.0** (são dados, não código).
- **Dois canais:** grátis e tempo real (Pro). No grátis, ameaças **críticas ou sendo exploradas agora saem na hora pra todo mundo**; o resto chega com 30 dias de atraso. O formato e a verificação de assinatura são os mesmos nos dois canais.
- Repo público separado (`<org>/gunter-intel`) com uma lista em JSON de **MCP servers, pacotes, hashes de ferramentas e padrões maliciosos conhecidos**: id, tipo, indicador, severidade, descrição, fonte/evidência, data.
- Cada release da lista é **assinada** (ed25519/minisign). O daemon baixa, **verifica a assinatura** e só então aplica. Cópia local pra uso offline.
- Comunidade pode mandar PR com novas ameaças (com evidência); a Saltbe revisa e publica.
- O firewall consulta a lista ao conectar um MCP e ao instalar/atualizar ferramentas.

## 3. Auditoria de segurança do app (knowledge pack + runner)

Crie **knowledge packs** versionados no repo (ex.: `gunter/knowledge/*.md`), carregados na sessão da CLI quando o usuário pede uma auditoria:

**Checklist de validação web/SaaS** (marque em cada item se é *revisão de código*, *teste dinâmico* ou *ambos*):
1. Geral: exposição de informação sensível (inclusive buscas públicas indexadas sobre o domínio do usuário — Gunter **sugere** as consultas, não automatiza buscador), configuração dev × produção
2. Frontend: validação de inputs no cliente, XSS, vazamento de informação na UI
3. Backend: validação no servidor, lógica de negócio, autorização e permissões
4. SQL Injection: todos os campos, stored procedures, UNION-based, blind
5. Autenticação fraca: senhas fracas/padrão, bloqueio após tentativas, timeout de sessão, reset de senha seguro, 2FA
6. IDOR: acesso direto sem auth, troca de parâmetros na URL, dados de outros usuários, IDs adivinháveis
7. Senhas no banco: texto claro, hashing adequado (bcrypt/Argon2) com salt
8. Força bruta: rate limiting, CAPTCHA, bloqueio temporário, monitoramento de padrões
9. Operações longas/uploads: timeouts, tratamento de erro, vazamento de memória (marcar como *confiabilidade*, não vulnerabilidade)
10. CSRF: tokens, SameSite, checagem de origem/referer
11. Upload sem validação: tipo, tamanho, conteúdo malicioso, renomeação segura, path traversal
12. Dependências vulneráveis: scan de libs, versões desatualizadas, CVEs, gestão de patches
13. Tokens: expiração, refresh, armazenamento seguro, revogação
14. Rate limit: por endpoint, usuário × bot, abuso, escala
15. Informação sensível exposta: logs, mensagens de erro detalhadas, comentários no código, variáveis de ambiente
16. SSRF: URLs em parâmetros, redirects, whitelist de domínios, requests internos
17. Cookies: HttpOnly, Secure, SameSite, domínio/path, expiração, gestão de sessão
18. CORS: headers, whitelist de origens, credenciais, métodos permitidos

**Runner:**
- Parte **estática** (código do projeto na sessão): scanners integrados (dependências/CVE, segredos, padrões perigosos) + revisão guiada pela CLI usando o checklist.
- Parte **dinâmica** (só alvos autorizados — regra 3): testes por categoria com payloads seguros por padrão; os que escrevem dados pedem aprovação.
- **Relatório:** nota A–F, achados por severidade, cada um com: o que é, por que importa (1 frase), evidência, **como corrigir** (trecho de código/config). Achado vira item rastreável (aberto → corrigido) pra alimentar as métricas.

## 4. Métricas de segurança (painel por projeto)

Calcular automaticamente o que dá pra medir de dentro do Brine:
- Vulnerabilidades por severidade (abertas/novas no mês); **taxa de não corrigidas** por severidade
- **Tempo médio de correção** (do achado ao commit/re-scan que o fecha)
- Dependências com CVE e há quanto tempo estão abertas
- Nota dos scans ao longo do tempo
- Firewall: chamadas bloqueadas, aprovações, ferramentas suspensas, **falsos positivos** (marcados pelo usuário)
- Cobertura: projetos/sessões com Gunter ligado

Métricas de **organização** que dependem de dados de fora (adoção de 2FA dos funcionários, phishing, treinamentos, compliance ISO/SOC 2, custo por incidente, reputação) → **fora do escopo agora**; não implemente.

## 5. Due diligence de fornecedor SaaS

Knowledge pack + fluxo guiado na CLI pra avaliar um SaaS antes de contratar/integrar:
1. Reputação, tempo de mercado, histórico de incidentes
2. Certificações (ISO 27001, SOC 2, GDPR, HIPAA quando aplicável)
3. Documentação de segurança e arquitetura, criptografia em trânsito/repouso, controle de acesso, armazenamento de dados
4. Backup/recuperação, monitoramento, resposta a incidentes
5. Contrato: responsabilidade por incidentes, auditoria, privacidade, rescisão e migração de dados
6. Validação contínua: KPIs, frequência de revisão, canal de incidentes, plano de contingência

Saída: checklist preenchido **com link/evidência pública pra cada item**; o que não tem evidência fica como "não verificado" — **nunca** afirmar certificação sem fonte.

## 5.1 Achar → consertar → testar de novo (o diferencial do Gunter)

Gunter **não é um pentester**: o espaço de pentest autônomo open source já está lotado. O diferencial é morar dentro do Brine, com o código do projeto aberto e agentes que sabem editar:

1. Gunter acha um problema (auditoria estática, teste dinâmico autorizado ou plugin de pentest).
2. Abre automaticamente uma **sessão de conserto** no Brine com o achado, a evidência e o trecho de código.
3. A sessão corrige numa branch/worktree própria.
4. Gunter **re-testa** o mesmo achado. Corrigido → prepara o diff/PR pra aprovação do usuário. Não corrigido → devolve pra sessão com o resultado (máx. 3 tentativas, depois pede ajuda humana).
5. O achado fecha nas métricas (tempo de correção) e o que foi aprendido vai pra memória do projeto ("esse tipo de IDOR já apareceu aqui").

Nada é mergeado sem aprovação. O usuário pode ligar só "achar" ou "achar + consertar".

## 5.2 Pentest como plugin (não construir um)

- Em vez de construir um pentester, o Gunter **roda pentesters open source existentes como plugins**, cada um **dentro de um container do Brine** (ex.: Strix, Apache-2.0 — confirmar licença e manutenção na Fase 0).
- Interface `PentestPlugin`: recebe alvo **verificado** + escopo, devolve achados num formato comum que entra no mesmo fluxo de relatório e de conserto (5.1).
- As regras de autorização (regra 3) valem pros plugins: o Gunter só passa alvo verificado e bloqueia tráfego do container pra fora do escopo.
- Plugin é opcional e desligado por padrão.

## 6. Grátis × pago (o que fica em cada repo)

**Repo aberto (este):** tudo das seções 1 a 5.2, completo e funcionando sem conta. Mais uma interface `CloudConnector` (desligada por padrão) que, com uma chave da conta Saltbe:
- troca o canal da Gunter Intel pro tempo real;
- recebe **agendamentos** de auditoria (semanal / a cada push) e os executa **no Brine do usuário, pela CLI dele**;
- envia **só achados e métricas** (nunca código, nunca segredo, nunca token) pro histórico na nuvem.

**Repo privado da Saltbe (fora deste prompt, vai no monorepo do Core):** agendador, histórico e painel na nuvem, alertas, entrega do canal tempo real.

Regra: o Gunter grátis **não pode ficar pior** por existir o pago. Nada das seções 1–5.2 é trancado.


## Fases

**Fase 0 — Plano (não codifique).** Mapa de onde o Gunter encaixa no código atual (MCP, sessões, redação de segredos, UI). Scanners candidatos com licença. Formato da Gunter Intel + esquema de assinatura e atualização. Como os knowledge packs entram na sessão da CLI. Modelo de ameaça em 10 linhas (inclui: e se a lista de ameaças for adulterada?). PARE.

**Fase 1 — Firewall.** Políticas, pin de definição, detecção por regras, inspeção de resultados, kill switch, log. Testes com MCPs maliciosos **criados por você** (casos maliciosos e benignos; meça falsos positivos). PARE.

**Fase 2 — Gunter Intel.** Repo da lista, formato, assinatura, updater com verificação, uso offline, consulta no firewall. PARE.

**Fase 3 — Knowledge packs + auditoria estática.** Checklist, scanners integrados, revisão guiada pela CLI, relatório. PARE.

**Fase 4 — Testes dinâmicos.** Verificação de alvo, testes por categoria contra um **app vulnerável de teste criado por você** (localhost), aprovação pra payloads que escrevem, rate limit. PARE.

**Fase 5 — Métricas.** Rastreamento de achados (aberto → corrigido), painel, histórico. PARE.

**Fase 6 — Due diligence.** Knowledge pack + fluxo + relatório com evidências. PARE.

**Fase 6.5 — Conserto automático.** Fluxo achar → sessão de conserto → re-teste → diff/PR pra aprovação, com limite de tentativas. Teste: no app vulnerável de teste, um IDOR é achado, corrigido por uma sessão e o re-teste passa. PARE.

**Fase 6.6 — Plugin de pentest.** Interface `PentestPlugin`, primeiro plugin rodando em container com escopo travado, achados entrando no fluxo de conserto. PARE.

**Fase 7 — CloudConnector.** O `CloudConnector` da seção 6, com um servidor falso local pra teste. Provar que o que sai pra nuvem é só achado/métrica (teste que falha se aparecer código ou segredo no payload). PARE.

## Pronto quando

- MCP com descrição envenenada é barrado; mudar uma ferramenta já aprovada a suspende sozinha
- MCP que está na Gunter Intel é bloqueado ao conectar; lista adulterada (assinatura inválida) é rejeitada
- No app vulnerável de teste, a auditoria acha SQLi, IDOR, cookie sem flags, CORS aberto e dependência com CVE — cada um com o conserto
- Domínio não verificado nunca recebe teste dinâmico (teste prova)
- Painel mostra tempo médio de correção depois de corrigir e re-escanear um achado
- Um achado vira PR corrigido e re-testado, esperando só a aprovação do usuário
- Plugin de pentest não consegue alcançar nada fora do alvo verificado (teste prova)
- Gunter desligado → Brine igual a antes; tudo funciona sem internet
- Sem conta Saltbe, todas as funções das seções 1–5.2 funcionam; com o CloudConnector ligado, nenhum código ou segredo sai da máquina (teste prova)
- `gunter/README.md` atualizado com o que de fato foi entregue (roadmap marcado)
