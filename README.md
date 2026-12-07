# Bluephish — análise automatizada de e-mails de phishing

**Português (Brasil)** · [English](README.en.md)

Análise automatizada de e-mails de phishing para um SOC/CSIRT. O Bluephish lê uma caixa de
correio monitorada, extrai os observáveis de cada e-mail suspeito (URLs, domínios, IPs,
endereços, hashes de anexos), passa todos por analisadores de reputação, pede a um **LLM**
uma avaliação de engenharia social e produz um veredito (`Safe`, `Suspicious` ou
`Malicious`) que ele pode registrar onde você escolher: uma pasta em disco, o Jira, qualquer
API REST por um conector genérico, ou o TheHive.

- Roda de forma **manual** (um analista escolhe o e-mail) ou **100% automática** (um agendador).
- Lê caixas do **Gmail** e do **Microsoft 365**.
- Verifica **SPF/DKIM/DMARC** do remetente e lê imagens embutidas com um modelo de visão.
- Controle de acesso por papéis, **autenticação em dois fatores** obrigatória, SSO e trilha de auditoria.
- Sessão em JWT estrito, cofre de segredos (AES-256-GCM), perfis de acesso, limite por IP e reCAPTCHA opcional.
- Feeds públicos de inteligência com consulta offline e um panorama externo de ameaças.
- **Expurgo no EOP:** tira das caixas do tenant o phishing já entregue, pelo Microsoft Defender
  for Office 365, com prévia dos números reais, confirmação e exclusão reversível.
- Quatro contêineres (vhost, frontend, API e PostgreSQL) em redes separadas, subidos por um script. TheHive, Jira e LLM são opcionais.

> **Novo na 3.0:** expurgo do phishing entregue pelo Defender for Office 365
> ([como configurar](docs/configuracao.md#5-expurgo-de-e-mails-entregues)), visualização de anexos
> de imagem, HTML e texto, a visão *Como entregue* com estilo de novo e uma interface responsiva.
> A raiz do repositório foi reorganizada: o instalador agora é `./docker/setup.sh`.
>
> **Atualizando?** Leia o [CHANGELOG](CHANGELOG.md) antes. Da 2.x é um `git pull` e o
> `./docker/setup.sh`; da 1.x, a 2.0 passou para Python 3.14, PostgreSQL e uma stack de quatro
> contêineres, e o contêiner antigo `thephish` precisa sair.

O Bluephish nasceu inspirado no [ThePhish](https://github.com/emalderson/ThePhish) e hoje é
um projeto independente. Se você conhece o original e quer ver como os dois se diferenciam,
leia [Bluephish e ThePhish](docs/bluephish-vs-thephish.md).

## Documentação

| | |
|---|---|
| [Configuração](docs/configuracao.md) | Caixa de e-mail, IA, destinos, analisadores, a whitelist e o expurgo no EOP |
| [Dúvidas gerais](docs/duvidas-gerais.md) | Como trocar o certificado, a porta, atualizar, fazer backup e outras perguntas comuns |
| [Solução de problemas](docs/solucao-de-problemas.md) | O que fazer quando algo dá errado, sintoma por sintoma |
| [Integrações opcionais](docs/integracoes/thehive.md) | TheHive e MISP |
| [DevSecOps](docs/devsecops.md) | A esteira de segurança do CI e o que ainda depende do dono do repositório |
| [Novidades e atualização](CHANGELOG.md) | O que mudou em cada versão e como atualizar |
| [Segurança](docs/seguranca.md) | Exposição de rede, autenticação e o que sai da máquina |
| [Arquitetura](docs/BLUEPHISH_ARCHITECTURE.md) | Modelo de dados, papéis, rotas e restrições conhecidas (em inglês) |
| [Diagramas](docs/diagrams.md) | O pipeline, a cadeia do veredito e a stack, desenhados a partir do código (em inglês) |

> **Vai mudar o código com um agente de IA?** Leia o [`CLAUDE.md`](.claude/CLAUDE.md) antes:
> consultar o grafo de conhecimento em `graphify-out/` antes de editar é obrigatório aqui,
> porque vários acoplamentos falham em silêncio.

---

## Primeiros passos

Siga estes passos na ordem. Levam cerca de dez minutos, a maior parte na primeira construção
da imagem.

### 1. Instale os pré-requisitos

- **Docker** com o **plugin Compose**. Confira: `docker compose version` precisa mostrar uma
  versão.
- **Git**.
- As portas **443** e **80** livres na sua máquina (dá para trocar: veja
  [Como mudo a porta](docs/duvidas-gerais.md#como-mudo-a-porta)).
- **4 GB de RAM livres** e alguns GB de disco. Em repouso a stack usa bem menos, mas a
  construção das imagens (o `yara-python` é compilado) pede mais memória, e o tempo que isso
  dura depende da sua CPU.

> **No Windows, execute os próximos passos pelo Git Bash, e não pelo PowerShell nem pelo
> CMD.** O PowerShell não executa arquivos `.sh`: digitar `./docker/setup.sh` lá apenas abre o
> script num editor. O Git Bash vem com o Git para Windows.

### 2. Baixe o projeto

```bash
git clone https://github.com/zalvs/Bluephish.git
```

### 3. Entre na pasta

```bash
cd Bluephish
```

### 4. Execute a instalação

```bash
./docker/setup.sh
```

O script cria o `docker/.env`, gera a chave mestra do cofre e a senha do PostgreSQL em
`docker/secrets/`, protege o arquivo de configuração que vai guardar suas credenciais,
constrói as imagens, sobe a stack e espera a interface responder. A primeira execução leva
alguns minutos. Pode ser executado de novo sem medo: nada que já esteja configurado é
sobrescrito. As mensagens dele saem em inglês; no fim você
deve ver `Setup complete - one manual step left`.

### 5. Crie o primeiro administrador

**Não existe conta padrão nem senha no código.** Crie a primeira:

```bash
cd docker
docker compose exec bluephish python3 manage.py create-admin
```

O comando pede um nome de usuário e uma senha (no mínimo **12 caracteres**), digitada duas
vezes e nunca exibida na tela (isso exige um terminal interativo: use `docker compose exec` sem `-T`). (`bluephish` é o nome do serviço da API no Docker.)

### 6. Abra o Bluephish

Acesse **<https://localhost>**. Para conferir sem navegador, `curl -k -s -o /dev/null -w '%{http_code}' https://localhost/login` deve imprimir `200`.

O certificado é autoassinado, então o navegador avisa uma vez: escolha *Avançado* e depois
*Continuar para localhost* (no Firefox, *Aceitar o risco e continuar*). Use `https` e
`localhost`: o login não funciona por HTTP puro, e a porta não é alcançável de outras
máquinas, de propósito. Para usar um certificado seu (PEM, PFX ou Let's Encrypt), use **Configurações → Certificados**; detalhes nas
[Dúvidas gerais](docs/duvidas-gerais.md#como-troco-o-certificado-https).

### 7. Entre e configure o segundo fator

Deixe um aplicativo autenticador pronto no celular (Google Authenticator, Microsoft
Authenticator, Authy ou qualquer aplicativo TOTP). A autenticação em dois fatores é
obrigatória e não pode ser desligada.

1. Na tela **Entrar**, digite o usuário e a senha que você criou no passo 5.
2. Na primeira vez aparece **Verificação em duas etapas** com um QR code. Leia-o com o
   aplicativo.
3. Digite o código de 6 dígitos que o aplicativo mostrar e clique em **Confirmar e entrar**.

Você cai na **Visão Executiva**, que ainda estará vazia.

### 8. Conecte sua caixa de e-mail

1. No **menu lateral**, grupo **SISTEMA**, clique em **Configurações**.
2. Abra a aba **E-mail**.
3. Escolha **Microsoft 365** ou **Gmail / Workspace** e preencha as credenciais.
4. Clique em **Salvar**.

O que cada provedor pede está em [Configuração](docs/configuracao.md#1-caixa-de-e-mail).
Se o item **Configurações** não aparecer no menu, o seu usuário não é `admin` nem
`global_admin`: só esses papéis o enxergam.

### 9. Opcional: IA e destinos dos vereditos

- **Configurações → IA** liga a avaliação por modelo de linguagem.
- **ADMINISTRAÇÃO → Integrações → Tickets** escolhe onde os vereditos são registrados.

Os dois são opcionais e estão descritos na [Configuração](docs/configuracao.md). Numa
instalação nova, os vereditos já são gravados em disco.

### 10. Faça a primeira análise

1. No grupo **PRINCIPAL**, abra **Caixa de e-mail** e clique em **Listar e-mails**.
2. Clique num e-mail para abri-lo (isso não o analisa).
3. Clique em **Analisar este e-mail** e acompanhe o log ao vivo.
4. Quando o veredito aparecer, o resultado fica em **E-mails analisados**.

### Algo deu errado?

- A [Solução de problemas](docs/solucao-de-problemas.md) lista os problemas comuns, sintoma
  por sintoma: o script abrir um editor, o navegador não alcançar a página, uma conta
  bloqueada, um celular perdido.
- As [Dúvidas gerais](docs/duvidas-gerais.md) respondem como fazer coisas: trocar o
  certificado, mudar a porta, atualizar, fazer backup.

---

## Uso no dia a dia

O menu lateral tem três grupos: **PRINCIPAL** (as telas de trabalho), **ADMINISTRAÇÃO**
(Usuários, Integrações, Auditoria) e **SISTEMA** (Configurações, Minha conta).

1. **Caixa de e-mail → Listar e-mails.** É somente leitura e nunca inicia uma análise. A caixa
   também é relida por um temporizador, então a fila se mantém atualizada.
2. Encontre o que você quer. A caixa de busca filtra a fila que o navegador já tem:
   remetente, assunto, UID, tipo e, para as denúncias cujo corpo já foi baixado, o conteúdo.
   Os termos se combinam, então `boleto itau` acha a denúncia cujo assunto diz um e cujo
   remetente é o outro.
3. Clique num e-mail para lê-lo. **Abrir não é analisar**: a mensagem continua não lida e na
   fila de todos. A prévia tem duas abas:
   - **Texto**, o texto extraído da mensagem. É o mais rápido de ler e não tem como se
     disfarçar.
   - **Como entregue**, a mensagem montada como o destinatário a viu, dentro de uma sandbox
     que não executa scripts nem segue links. Cada link mostra seu destino real ao lado do
     texto, e um link cujo texto cita um domínio mas aponta para outro é marcado. Os anexos
     são listados com tamanho, tipo real e SHA-256; o arquivo em si nunca sai do contêiner.
     Leia a nota sobre requisições de saída em [Segurança](docs/seguranca.md) antes de usar
     esta visão numa rede isolada.
4. Para analisar um e-mail, clique em **Analisar este e-mail**. Para vários, marque-os na
   lista e clique em **Rodar scan**.
5. Acompanhe o log ao vivo; o veredito aparece no final. O resultado vai para todo destino
   habilitado, e um destino fora do ar nunca desfaz o veredito. Os e-mails Suspicious esperam
   em **Filas de Trabalho** por um analista.
6. Depois da análise:
   - **E-mails analisados** guarda o histórico, com filtros por veredito e período, e
     permite reanalisar, reclassificar, bloquear indicadores e adicionar à whitelist.
   - **Visão Tática** mostra o phishing confirmado e a metodologia do score.
   - **Visão Executiva** resume os indicadores do período.
   - O **Assistente IA**, ao lado do caso aberto, responde perguntas sobre aquele caso.
   - **Panorama externo** cruza as notícias de ameaças das fontes públicas com os seus casos.
7. Se o phishing chegou a outras caixas, um admin pode expurgá-lo pelo caso, com **Expurgar no
   EOP**: escolhe os indicadores e o período, confere a prévia com os números reais e confirma.
   Precisa do Defender for Office 365 Plano 2; veja
   [Configuração](docs/configuracao.md#5-expurgo-de-e-mails-entregues).

### Papéis

| Papel | O que enxerga e pode fazer |
|---|---|
| `analyst` | Telas do grupo PRINCIPAL: listar e analisar e-mails, reanalisar um original guardado, decidir uma reclassificação, usar o assistente IA do caso, ler a whitelist. Em **Minha conta**, troca a própria senha |
| `admin` | Tudo isso **mais** Configurações, Integrações e Auditoria (exceto SSO corporativo e onde a trilha de auditoria é guardada), edições da whitelist, bloquear indicadores, expurgar no EOP e desfazer uma reclassificação |
| `global_admin` | Tudo isso **mais** Usuários, reinício de senha e de segundo fator, SSO corporativo, o local da trilha de auditoria e regras permanentes da whitelist |

## Comandos comuns

Rode a partir do diretório `docker/`.

```bash
# Usuários
docker compose exec bluephish python3 manage.py create-admin        # primeiro global_admin
docker compose exec bluephish python3 manage.py create-user         # usuário adicional, qualquer papel
docker compose exec bluephish python3 manage.py list-users
docker compose exec bluephish python3 manage.py reset-password NOME
docker compose exec bluephish python3 manage.py reset-mfa NOME      # celular perdido ou trocado
docker compose exec bluephish python3 manage.py unlock NOME         # limpar o bloqueio de uma conta

# Em execução
docker compose up -d --build           # reconstrói depois de uma mudança no código
docker compose logs -f bluephish        # a API (também: vhost, frontend, db)
docker compose restart bluephish
docker compose down                     # para (os dados em vol/ e secrets/ são mantidos)
```

## Onde ficam as coisas

| Caminho | Conteúdo |
|---|---|
| `app/` | A aplicação e os testes dela, embutidos na imagem na hora do build |
| `docker/` | Tudo para instalar e rodar: `setup.sh`, o arquivo compose, as imagens do nginx e o estado da instalação |
| `docs/` | Documentação em português, a arquitetura, o roadmap e os diagramas; a versão em inglês dos guias fica em `docs/en/` |
| `tools/` | O que não faz parte da aplicação no ar: o teste de carga e as configurações dos scanners do CI (Semgrep, Trivy, gitleaks, hadolint) |
| `docker/docker-compose.yml` | Quatro serviços: `vhost` (as únicas portas publicadas, em `127.0.0.1` por padrão), `frontend`, `bluephish` (a API) e `db` (PostgreSQL) |
| `docker/.env` | Ajustes da instalação: ignorado pelo git, criado pelo `docker/setup.sh` |
| `docker/secrets/` | **Faça backup à parte.** `master.key` (o cofre) e `db.password` (PostgreSQL), criados pelo `setup.sh` |
| `docker/thephish_conf_files/` | Configuração viva, escrita pela aplicação |
| `docker/vol/` | **Dados persistentes: faça backup.** PostgreSQL em `vol/postgres/`, log de auditoria, mensagens guardadas, certificados |

> **Rode sempre o `docker compose` a partir do diretório `docker/` deste repositório.** Todo
> volume é relativo ao arquivo do compose, então rodá-lo a partir de uma cópia da árvore liga o
> contêiner, em silêncio, a um `vol/` diferente e vazio. Veja a
> [Solução de problemas](docs/solucao-de-problemas.md).

## Licença

GNU AGPL-3.0, veja o [LICENSE](LICENSE). Inspirado no
[emalderson/ThePhish](https://github.com/emalderson/ThePhish), que também é AGPL-3.0.
