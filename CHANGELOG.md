# Changelog

Todas as mudanças relevantes do Bluephish ficam aqui. O formato segue o
[Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e as versões seguem o
[Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [3.0.0] - 2026-12-07

A 3.0 traz o **expurgo de e-mails entregues** pelo Microsoft Defender for Office 365, a
visualização de anexos e uma interface responsiva, e reorganiza a raiz do repositório em
quatro pastas. Os dados, a configuração e o banco não mudam: vindo da 2.x, a atualização é um
`git pull` e o instalador no lugar novo. Siga [Atualizando da 2.x](#atualizando-da-2x).

### Mudanças incompatíveis

- **O instalador saiu da raiz: `./setup.sh` agora é `./docker/setup.sh`.** Ele roda de
  qualquer pasta, e os caminhos dele continuam relativos à raiz do repositório, então
  `docker/.env` e `docker/secrets/` ficam onde estavam. Um script ou cron que chamava
  `./setup.sh` precisa do caminho novo.
- **A raiz tem quatro pastas: `app/`, `docker/`, `docs/` e `tools/`.** Na raiz ficam só o
  README, o CHANGELOG, a LICENSE, o VERSION e o que alguma ferramenta só lê dali.
  - `BLUEPHISH_ARCHITECTURE.md`, `ROADMAP.md` e `diagrams.md` foram para `docs/`.
  - `SECURITY.md` foi para `.github/SECURITY.md`.
  - `CLAUDE.md` foi para `.claude/CLAUDE.md`; o `AGENTS.md` continua na raiz, apontando para ele.
- **As configurações das ferramentas do CI foram para `tools/`:**
  - `.semgrep/` → `tools/semgrep/`;
  - `.trivyignore.yaml` → `tools/trivyignore.yaml`;
  - `.gitleaksignore` → `tools/gitleaksignore` (o job do gitleaks passa `--gitleaks-ignore-path`);
  - `.hadolint.yaml` → `tools/hadolint.yaml`;
  - o teste de carga `loadtest/` → `tools/loadtest/`.

  Um fork com CI próprio que lia os caminhos antigos precisa atualizá-los.

### Adicionado

- **Expurgo no EOP.** Num caso analisado, o botão **Expurgar no EOP** procura no Defender os
  e-mails **entregues** com os indicadores escolhidos e os move para os Itens Recuperáveis de
  cada caixa. A exclusão é reversível (*soft delete*) e se desfaz pelo portal do Defender.
  - **Indicadores:** URL, domínio de URL e remetente, só os observáveis do caso; o servidor
    recusa qualquer outro.
  - **Período:** de 1 a 30 dias, ou personalizado. Um início anterior aos 30 dias que o
    *advanced hunting* guarda é recusado com esse motivo, em vez de voltar vazio.
  - **Prévia com os números reais:** e-mails, cópias, remetentes, destinatários e assuntos.
    Um remetente não registrado é contado como **desconhecido**, nunca como zero. Cópias já
    fora da caixa e a caixa monitorada ficam de fora. Acima de 2.000 cópias a lista vem
    truncada e o expurgo não é oferecido.
  - **Confirmação explícita:** o expurgo aplica exatamente as cópias da prévia, por um token
    de uso único preso ao usuário e ao caso, válido por 15 minutos. As cópias vão em lotes de
    100, e cada lote traz o link da Central de ações do Defender.
  - **Indicador de uso amplo:** o domínio da própria organização, os de provedores grandes e
    um remetente interno são marcados na tela, na prévia, na confirmação e na auditoria.
  - **Permissões:** só `admin` ou acima consulta, expurga e configura (`action.purge`, que um
    perfil de acesso não dá a um analista). Configuração, teste, consulta e expurgo vão para a
    trilha de auditoria, e o segredo nunca volta ao navegador.
  - **Requisitos:** Defender for Office 365 Plano 2 (ou Microsoft 365 E5) e um aplicativo no
    Entra ID com as permissões de aplicativo `ThreatHunting.Read.All` e
    `SecurityAnalyzedMessage.ReadWrite.All`, com consentimento do administrador. A remediação
    usa um endpoint **beta** do Microsoft Graph.
  - **Onde configurar:** **Integrações → Bloqueio**. Passo a passo em
    [Configuração](docs/configuracao.md#5-expurgo-de-e-mails-entregues).
- **Visualização de anexos**, ao lado do hash, decidida pelo tipo lido dos bytes, nunca pelo
  nome:
  - imagem, até 6 MB e nunca SVG;
  - HTML, pelo mesmo sanitizador do corpo e no mesmo iframe sandbox. Os campos de formulário
    viram texto inerte, e o destino do formulário aparece também fora do frame;
  - texto.

  Executável, PDF, arquivo compactado e Office continuam só com o hash. O teto é de 12 MB por
  e-mail, e um anexo não exibido diz por quê.
- **Interface responsiva.** Os degraus do layout são medidos em `rem` (*container queries*),
  então zoom, a fonte do navegador e o controle **aA** quebram o layout do mesmo jeito. Abaixo
  de cerca de 860 px o menu vira gaveta.
- Rotas novas:
  - `GET`/`POST /api/eop-purge` e `POST /api/eop-purge/test`;
  - `GET /api/cases/<ref>/purge`, `POST /api/cases/<ref>/purge/preview` e
    `POST /api/cases/<ref>/purge`;
  - `GET /email-frame/<token>`.

### Alterado

- Na **Visão Tática**, os assuntos predominantes ficam na coluna da esquerda, embaixo dos
  remetentes. A barra de cada assunto passa a ser a fatia dele no total (`/api/insights` ganha
  `subjectsTotal`), e o mesmo vale para a Visão Executiva.
- As notas longas de Configurações, Auditoria, Segurança e Certificados ficaram cerca de 30%
  menores, sem perder fato que mude o que o admin faz.
- **Reclassificar um Seguro como Malicioso** (o falso negativo) passa a ser possível. O
  motivo é obrigatório e auditado, e nada é enviado nem ensinado.
- O rótulo de versão na interface diz BluePhish 3.0.

### Corrigido

- **A visão *Como entregue* voltou a ter estilo.** O iframe usava `srcdoc`, que herda a CSP do
  painel, e desde que `style-src` perdeu `'unsafe-inline'` (2.0) o e-mail aparecia sem cor nem
  layout. O documento agora sai de `/email-frame/<token>`, com CSP própria (sandbox, sem
  script, `img-src data:`). A CSP do painel não muda. O token só responde a quem o recebeu e
  vence em 2 horas.
- **Uma imagem anexada pelo Gmail não aparecia em lugar nenhum.** O Gmail põe `Content-ID` em
  todo anexo, e ela era tomada por imagem embutida. Agora só é parte do layout a imagem que a
  marcação referencia; as outras vão para a lista de anexos, com hash e visualização. Os
  e-mails já guardados são remontados.
- Os controles de uma página HTML anexada aparecem um por linha e entre colchetes, legíveis
  mesmo sem CSS.
- O cartão "Analisando o e-mail UID N" acompanha a análise a que pertence, em vez de ficar
  sobre outro e-mail aberto.
- Links da documentação quebrados pela reorganização.

### Atualizando da 2.x

Faça na raiz do repositório, na máquina que roda o Bluephish.

1. **Backup** de `docker/vol/` e, separado, de `docker/secrets/`
   ([como](docs/duvidas-gerais.md#como-faço-backup-e-restauro)).
2. **Atualize o código:**
   ```bash
   git pull --ff-only
   ```
   O `configuration.json` não muda nesta versão, então o `pull` não esbarra nele.
3. **Rode o instalador, no caminho novo:**
   ```bash
   ./docker/setup.sh
   ```
   Ele não sobrescreve nada e reconstrói as imagens. Um `docker compose restart` sozinho sobe
   a imagem **antiga**.
4. **Confira:** `cd docker && docker compose ps` deve mostrar `vhost`, `frontend`, `bluephish`
   e `db` em Up. A interface diz *BluePhish 3.0* no topo do menu.
5. **Opcional:** para usar o expurgo, siga
   [Configuração](docs/configuracao.md#5-expurgo-de-e-mails-entregues).

Para voltar à 2.x: `git checkout` do commit anterior e `./setup.sh` (na 2.x o instalador ficava
na raiz). O banco e a configuração não mudaram, então nada precisa ser restaurado.

**Vindo da 1.x:** siga [Atualizando da 1.x](#atualizando-da-1x), trocando `./setup.sh` por
`./docker/setup.sh` no passo 4.

## [2.0.0] - 2026-11-27

A 2.0 troca a base inteira da instalação: Python 3.14, PostgreSQL e uma stack de quatro
contêineres em redes separadas. **Uma instalação 1.x não atualiza com um `git pull` simples:**
siga [Atualizando da 1.x](#atualizando-da-1x) abaixo.

### Mudanças incompatíveis

- **Python 3.8 → 3.14.** A imagem da API parte de `python:3.14-slim-trixie` fixada por digest,
  com um lock novo de dependências (`app/requirements.txt`). O Python 3.8 estava sem suporte.
- **SQLite → PostgreSQL.** O banco sai do arquivo `thephish.db` e vai para um PostgreSQL 17 em
  contêiner próprio (`db`), numa rede `internal` que só a API alcança. Na primeira subida a API
  copia o `thephish.db` para o PostgreSQL numa transação só, guarda uma cópia
  `thephish.db.pre-postgres-<data>.bak` e grava `thephish.db.migrated` para nunca copiar duas
  vezes. Se a cópia falha, nada é gravado e a API não sobe (`docker logs bluephish` diz por quê).
- **O `setup.sh` gera a senha do banco e a chave mestra do cofre** em `docker/secrets/`
  (`db.password` e `master.key`). Os dois arquivos ficam fora de `docker/vol/`, o git os ignora,
  e devem ir num backup separado do de `docker/vol/`.
- **Um contêiner → quatro.** `vhost` (nginx, as únicas portas publicadas), `frontend` (nginx),
  `bluephish` (a API) e `db` (PostgreSQL). Entre vhost, frontend e API o tráfego é TLS com uma CA
  interna que a API gera na primeira subida.
- **A porta 8080 deixou de existir.** O painel responde em `https://localhost` (443 e 80, ligadas a
  `127.0.0.1` por padrão). `BLUEPHISH_HTTPS_PORT`, `BLUEPHISH_HTTP_PORT` e `BLUEPHISH_BIND` em
  `docker/.env` trocam isso. Um `docker-compose.override.yml` da 1.x que mexia nas `ports` do
  serviço `thephish` não vale mais.
- **Serviços e contêineres renomeados:** o serviço `thephish` virou `bluephish`, e os contêineres
  são `bluephish`, `bluephish-db`, `bluephish-frontend` e `bluephish-vhost`. Os comandos
  `docker compose exec thephish ...` passam a ser `docker compose exec bluephish ...`.
  `BLUEPHISH_CONTAINER` e `BLUEPHISH_IMAGE` saíram do `.env`.
- **`THEPHISH_SECRET_KEY` não é mais necessário.** A sessão é um JWT estrito com a chave guardada
  cifrada no cofre. Se a variável continuar no `.env`, o `setup.sh` avisa; removê-la desloga todo
  mundo uma vez.
- **O `docker-compose.integrations.yml` saiu.** TheHive e MISP são instalados à parte; o TheHive
  continua como destino de registro. Veja [docs/integracoes/thehive.md](docs/integracoes/thehive.md).
- **SSO:** o endereço público muda (o vhost na 443). Defina `BLUEPHISH_BASE_URL` e atualize a
  redirect URI no Entra ID.

### Adicionado

- **Cofre de segredos:** AES-256-GCM com salt por segredo, fora do `configuration.json` e do
  `.env`. Os segredos que ainda estiverem em texto no `configuration.json` são selados na subida
  (`manage.py vault-seal` e `vault-status` fazem isso à mão).
- **Sessão local em JWT estrito**, com revogação no servidor pelo `jti`.
- **Perfis de acesso:** telas, abas e ações por conta, para mais ou para menos que o papel.
- **Auto logoff** configurável, com aviso antes de desligar.
- **Limite de requisições por IP** e banimento de IP, com lista de liberados.
- **reCAPTCHA v3** opcional no login por senha (aba Segurança).
- **Tela de certificados** (Configurações → Certificados): PEM, PFX ou Let's Encrypt, com recarga
  do vhost; `manage.py cert-import` como saída de emergência.
- **Feeds públicos de inteligência** com consulta offline (tela de analisadores).
- **Panorama externo:** coleta de RSS de fontes públicas, classificação, cruzamento com os casos,
  card na Visão Executiva e resumo por IA opcional.
- **Esteira DevSecOps no CI:** gitleaks no histórico inteiro, Bandit, Semgrep, Trivy (SCA, IaC e
  imagem como gate), hadolint, SBOM e ações fixadas por SHA. Veja [docs/devsecops.md](docs/devsecops.md).
- `SECURITY.md`, `CODEOWNERS` e um script de carga e estresse em `loadtest/`.

### Alterado

- **O último `global_admin` local ativo fica travado:** não pode ser rebaixado, desativado nem
  excluído, mesmo com um `global_admin` vindo do SSO.
- **CSP sem `'unsafe-inline'`** em `style-src`, e com `frame-ancestors`, `base-uri`, `object-src`
  e `form-action` fechados. Toda resposta, menos `/static`, sai com `Cache-Control: no-store`.
- `no-new-privileges` nos contêineres.
- O segundo fator tem desafio com prazo de 45 s e 3 tentativas, e pareamento com 2 minutos.
- Ninguém muda o próprio papel.

### Corrigido

- Um e-mail hostil não congela mais o servidor na extração de indicadores, não esgota a cota
  das APIs de reputação e não grava milhares de observáveis no TheHive.
- Chamadas ao Microsoft Graph, ao Exchange Online, ao TheHive, ao LLM e dos analisadores não
  seguem redirect; a paginação do Graph só segue `nextLink` que continua no Graph; o `feedUrl`
  do OpenPhish e o IP do syslog passam pela trava de SSRF; as chamadas da MSAL têm prazo.
- O JWT recusa cabeçalho com campo que a aplicação não emite.
- A sessão não cai quando o relógio recua alguns segundos (VM do Docker Desktop).
- Os achados altos e médios da revisão de segurança da stack.

### Removido

- O `docker-compose.integrations.yml` e o `docker/thehive/application.conf` (veja acima).
- Os diagramas estáticos em `docs/diagramas/`: o [`diagrams.md`](docs/diagrams.md) volta a trazer o
  Mermaid embutido, que o GitHub desenha. Os diagramas de deployment e do modelo de dados ainda
  mostram a stack 1.x (um contêiner, SQLite) e serão redesenhados; para a stack da 2.0 vale o
  [`docker/README.md`](docker/README.md).

### Atualizando da 1.x

Faça na raiz do repositório, na máquina que roda o Bluephish. Comandos para Linux.

1. **Backup**, com a 1.x ainda instalada:
   ```bash
   cd docker && docker compose stop && cd ..
   sudo tar czf ~/bluephish-1x-$(date +%F).tar.gz docker/vol docker/thephish_conf_files docker/.env $(ls docker/docker-compose.override.yml 2>/dev/null)
   ```
2. **Derrube a stack 1.x antes de atualizar** (o compose novo não conhece o serviço `thephish`):
   ```bash
   cd docker && docker compose down && cd ..
   docker ps -a --format '{{.Names}}' | grep -x thephish && docker rm -f thephish
   ```
   Um `docker-compose.override.yml` que mudava a porta ou os nomes da 1.x deve ser removido
   (ou reescrito para o serviço `bluephish`).
3. **Atualize o código:**
   ```bash
   git pull --ff-only
   ```
   Se o `git pull` abortar por causa do `docker/thephish_conf_files/configuration.json`, siga
   [Como atualizo para uma versão nova](docs/duvidas-gerais.md#como-atualizo-para-uma-versão-nova).
4. **Rode o setup:**
   ```bash
   ./setup.sh
   ```
   Ele cria `docker/secrets/master.key` e `docker/secrets/db.password`, constrói as três imagens
   (a primeira compilação do `yara-python` leva alguns minutos) e sobe a stack. Na primeira
   subida a API migra o `thephish.db` para o PostgreSQL e sela os segredos do `configuration.json`
   no cofre.
5. **Confira a migração:**
   ```bash
   cd docker
   docker compose ps                                   # vhost, frontend, bluephish e db em Up
   docker compose logs bluephish | grep -i migra       # "migração do SQLite para o PostgreSQL concluída"
   ls vol/thephish_data/ | grep thephish.db            # .migrated e .pre-postgres-<data>.bak
   ```
   Entre com os mesmos usuários de antes em `https://localhost` (numa VPS, por túnel:
   `ssh -L 8443:127.0.0.1:443 usuario@servidor` e `https://localhost:8443`).
6. **Opcional:** remova `THEPHISH_SECRET_KEY` de `docker/.env` e rode `docker compose up -d`
   (todos são deslogados uma vez). Se usa SSO, defina `BLUEPHISH_BASE_URL` e atualize a redirect
   URI. Para expor o painel, `BLUEPHISH_BIND=0.0.0.0` com um certificado real em
   Configurações → Certificados.
7. **Daqui para frente**, faça backup de `docker/vol/` (ou `docker compose exec db pg_dump -U
   bluephish bluephish`) e, separado, de `docker/secrets/`.

Para voltar à 1.x: `docker compose down`, `git checkout v1.0.0` (ou o commit anterior), restaure o
backup do passo 1 e suba como antes. O `thephish.db` original não é alterado pela migração.

**Diff completo:** [v1.0.0...v2.0.0](https://github.com/zalvs/Bluephish/compare/v1.0.0...v2.0.0)

## [1.0.0] - 2026-10-15

Primeira versão pública: um contêiner, SQLite, Python 3.8, documentação em português com
versão em inglês.

[3.0.0]: https://github.com/zalvs/Bluephish/releases/tag/v3.0.0
[2.0.0]: https://github.com/zalvs/Bluephish/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/zalvs/Bluephish/releases/tag/v1.0.0
