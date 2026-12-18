# OWASP Top 10 (2025) — SecureAPI Lab

Passada **leve e prática** sobre o Top 10 da OWASP no SecureAPI Lab. A01 recebeu
uma auditoria rigorosa (documento próprio); os itens A02–A10 têm verificação
baseline — o objetivo aqui é **demonstrar que os controles existem** e são
testáveis, não esgotar cada tema.

| Campo | Valor |
| --- | --- |
| Base | OWASP Top 10 — 2025 |
| Testes | `tests/security/owasp-baseline.test.ts` + `tests/security/a01-broken-access-control.test.ts` |
| Resultado | `Test Suites: 4 passed` · `Tests: 52 passed` |

## Panorama

| Item | Categoria | Como tratamos | Evidência |
| --- | --- | --- | --- |
| A01 | Broken Access Control | RBAC (`authorizeRoles` / `authorizeSelfOrAdmin`) + revalidação do papel no banco a cada requisição | `a01-broken-access-control.test.ts` |
| A02 | Security Misconfiguration | `helmet()`, CORS restrito a `CORS_ORIGIN`, `x-powered-by` desativado | `owasp-baseline.test.ts` → A02 |
| A03 | Software Supply Chain Failures | `package-lock.json` + versões fixadas; `npm audit` no ciclo | `owasp-baseline.test.ts` → A03 |
| A04 | Cryptographic Failures | senha com `bcrypt` (cost 12); campo `password` nunca retorna | `owasp-baseline.test.ts` → A04 |
| A05 | Injection | `zod` com `.strict()` + consultas parametrizadas (Prisma) | `owasp-baseline.test.ts` → A05 |
| A06 | Insecure Design | rate limit (100 req/15 min) e corpo limitado a 10 kb | `owasp-baseline.test.ts` → A06 |
| A07 | Authentication Failures | política de senha (≥12), JWT curto (15 min), erro de login genérico | `owasp-baseline.test.ts` → A07 · `auth.test.ts` |
| A08 | Software/Data Integrity Failures | assinatura do JWT (HS256) verificada; token adulterado é rejeitado | `owasp-baseline.test.ts` → A08 |
| A09 | Security Logging/Alerting Failures | respostas de erro genéricas, sem `stack` nem dado sensível | `owasp-baseline.test.ts` → A09 |
| A10 | Mishandling of Exceptional Conditions | JSON malformado → 400, recurso ausente → 404, corpo grande → 413 | `owasp-baseline.test.ts` → A10 |

## Destaques por item

- **A02 — Security Misconfiguration.** O `helmet` envia `X-Content-Type-Options:
  nosniff`, `X-Frame-Options: SAMEORIGIN` e CSP; o `X-Powered-By` é removido. O
  CORS não reflete origem arbitrária nem usa `*`.
- **A03 — Supply Chain.** Há lockfile e nenhuma dependência usa `*`/`latest`.
  O `npm audit` atual reporta **19 vulnerabilidades (18 moderate, 1 high)**, todas
  em ferramental de build:
  - `tar` (high) — extração de arquivo;
  - `glob` / `minimatch` (moderate) — usados por Jest e ferramentas de teste.
  Como não entram no runtime da API, o risco é baixo, mas o acompanhamento é
  parte do controle.
- **A04 — Cryptographic Failures.** A senha é gravada como hash `bcrypt`
  (`$2…`) e nunca em texto puro; nenhuma resposta expõe o campo `password`.
- **A05 — Injection.** Entradas maliciosas são neutralizadas: injeção de
  operador (`{$ne: null}`) e poluição de protótipo (`__proto__`) são rejeitadas
  pelo schema; carga estilo SQL é armazenada como **texto literal** (consulta
  parametrizada — nada é executado).
- **A06 — Insecure Design.** Limites por design: rate limit global e
  `express.json({ limit: "10kb" })` (corpo grande → `413`).
- **A07 — Authentication Failures.** Senha fraca é recusada no cadastro e o
  login responde com mensagem idêntica para e-mail inexistente e senha errada
  (evita enumeração de usuários).
- **A08 — Integrity Failures.** O conteúdo do JWT é assinado; alterar o payload
  invalida a assinatura (`401`).
- **A09 — Logging/Alerting.** Erros de validação não ecoam o valor enviado nem
  `stack`; mensagens são genéricas ("Token inválido ou expirado.").
- **A10 — Exceptional Conditions.** Condições de exceção são tratadas com o
  status correto, sem virar `500`.

## Como reproduzir

```powershell
npm test                                                     # suíte completa (52 testes)
npx jest tests/security/owasp-baseline.test.ts               # só A02–A10
npx jest tests/security/a01-broken-access-control.test.ts    # só A01
npm audit                                                    # dependências (A03)
```

## Próximos passos (opcional)

- A03: avaliar atualização das dependências de build (Jest/`tar`/`glob`).
- A09: centralizar logs estruturados e alertar em negações de acesso repetidas.
- A01: considerar revogação explícita de sessão (*token version* / *deny-list*).
