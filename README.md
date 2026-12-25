# web-shop (honeypot)

Honeypot web para Cloudflare Workers + D1, no plano gratuito. Baseado em
[Claniel/web-honeypot](https://github.com/Claniel/web-honeypot) (MIT, commit `a4b5d64`).

Imita uma loja WordPress/WooCommerce com arquivos vazados, painéis de login, APIs e
erros falsos. As iscas ficam em `src/lures.js`; nenhuma credencial é real.

`src/lures-recent.js` cobre produtos com falhas exploradas entre 25/nov e 23/dez de 2026
(catálogo KEV da CISA). A etiqueta `Alvo do KEV` no painel mostra quem procura esses
produtos; não prova que a falha específica foi tentada.
Regista e classifica cada visita e mostra tudo num painel.

## Publicar

1. Crie um repositório **privado** no GitHub e envie esta pasta.
2. Cloudflare: **Workers & Pages > Create application > GitHub**, escolha o repositório.
   - Nome do Worker: `web-shop` (igual ao `name` em `wrangler.jsonc`)
   - Build command: vazio
   - Deploy command: `npx wrangler deploy`
   - O banco D1 é criado no primeiro deploy.
3. No Worker: **Settings > Variables and Secrets > Add**, tipo **Secret**,
   nome `DASHBOARD_PASSWORD`, com uma senha longa e única. Clique em **Deploy**.
4. Abra `https://web-shop.<sua-conta>.workers.dev/_dashboard/`.
   Usuário `admin` e a senha do passo 3.

Sem o secret, o painel fica fechado (erro 503), mas a armadilha já funciona.

## Mudanças em relação ao original

- Painel com senha (`src/auth.js`); no original é público.
- Cartões, CVV, validade e dados pessoais são escondidos em mais formatos.
- Nome público neutro. Removidos Docker, demo, site de docs e workflows.

## Privacidade

Guarda o IP completo (`STORE_IPS` em `wrangler.jsonc`), visível só no painel com senha.
IP é dado pessoal (RGPD/LGPD): use só para segurança e não publique a lista.
Não guarda senhas, só o tamanho. Eventos e IPs são apagados após 30 dias. Texto livre em mensagens ainda pode conter
dados pessoais: não partilhe o painel nem exporte os dados sem rever.

## Comandos

- `npm test`: testes
- `npm run smoke`: teste completo com ataques simulados no Worker local
- `npm run dev`: Worker local
