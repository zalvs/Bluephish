# Troubleshooting

[Português (Brasil)](../solucao-de-problemas.md) · **English**

Common problems and how to fix them, **symptom by symptom**. Commands run from the `docker/`
directory unless said otherwise. If your question is "how do I do X" (change the certificate,
change the port, update, back up), see the [FAQ](faq.md).

- [Starting Bluephish](#starting-bluephish)
- [Signing in](#signing-in)
- [Mailbox and analysis](#mailbox-and-analysis)
- [The interface](#the-interface)
- [Optional integrations](#optional-integrations)
- [EOP purge](#eop-purge)

To see what the application is saying, always use:

```bash
docker compose logs --tail 100 bluephish
```

## Starting Bluephish

| Symptom | Cause and fix |
|---|---|
| `./docker/setup.sh` opens VS Code (or an editor) instead of running | You are in PowerShell/CMD, which cannot execute `.sh` files, so it opens the file with the associated program. Use **Git Bash**, or call Git's bash explicitly: `& 'C:\Program Files\Git\bin\bash.exe' -lc "cd '/c/path/to/Bluephish' && ./docker/setup.sh"`. The bare `bash.exe` in `System32` is WSL, where Docker Desktop is usually not on the `PATH`. |
| `docker is required but was not found in PATH.` | Docker is not installed, or the terminal was opened before the installation. Install Docker and **open a new terminal**. |
| `the 'docker compose' plugin is required (Docker Desktop or docker-compose-plugin).` | `docker compose version` must work. Install Docker Desktop, or the `docker-compose-plugin` package on Linux. |
| `the Docker daemon is not reachable. Start Docker and re-run.` | Docker is installed but stopped. On Windows and macOS, open **Docker Desktop** and wait until it reports it is running; on Linux, `sudo systemctl start docker`. Run `./docker/setup.sh` again. |
| `set: pipefail: invalid option name`, or `/usr/bin/env: 'bash\r': No such file or directory` | **Linux and macOS.** The script was checked out with **CRLF** line endings. A `.gitattributes` now forces LF, so re-clone, or fix the copy in place: `sed -i 's/\r$//' setup.sh` (on macOS: `sed -i '' 's/\r$//' setup.sh`). In Git Bash on Windows the script runs even with CRLF. |
| `ports are not available: exposing port TCP 127.0.0.1:443 ... bind` (Windows), or `port is already allocated` (Linux) | Another program already uses port 443 or 80 (another web server, or the `thephish` container of a 1.x installation). Find out which: on Windows, `netstat -ano \| findstr :443`; on Linux, `ss -ltnp \| grep -E ':(443\|80) '`. Close it, remove the old container, or change Bluephish's ports (see [How do I change the port](faq.md#how-do-i-change-the-port)). |
| `not up after 5 minutes. Check the logs with:  docker logs bluephish` | The image was built but the application did not answer. Read the log (`docker compose logs --tail 100 bluephish`) and look for the last error. The most common causes are a certificate and key that do not match (row below) and lack of memory: check that 4 GB are free. |
| The browser cannot reach the app | Use **`https://`** (not `http://`) and **`localhost`**: the port is bound to `127.0.0.1`, so the machine's LAN IP will not work, by design. If you need access from another machine, see the [FAQ](faq.md#how-do-i-access-it-from-another-machine). |
| Certificate warning in the browser | Expected: the factory certificate is self-signed. Accept it once, or replace it with your own: [How do I change the HTTPS certificate](faq.md#how-do-i-change-the-https-certificate). |
| After changing the certificate the page does not open, or the browser refuses it | In 2.0 the **Configurações → Certificados** screen refuses a pair that does not match, but a certificate with the wrong name, or a self-signed one over a CA one with HSTS already stored in the browser, locks you out of the screen. Swap the pair from a terminal with `manage.py cert-import` (see [How do I change the HTTPS certificate](faq.md#how-do-i-change-the-https-certificate)). |
| Suddenly every account is unknown, and the log shows **a new TLS certificate being generated** | Bluephish was started from the wrong directory. Every volume in `docker-compose.yml` is relative to the file (`./vol/...`), so a `docker compose up` run from a git worktree or a copy of the tree points the container at an **empty** `vol/`: a fresh database with no users, a new certificate, and the placeholder `configuration.json` instead of your credentials. Nothing is lost: your data is still in the real `docker/vol/`. Start it from the repository's own `docker/` directory and check with `docker inspect $(docker compose ps -q thephish) --format '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}'`: no path should point anywhere unexpected. |

## Signing in

| Symptom | Cause and fix |
|---|---|
| Logged out after every restart | There is no vault master key (`docker/secrets/master.key`). Run `./docker/setup.sh`: it generates the key, and the application then keeps its session key encrypted in the database. |
| Login says "Invalid username or password" and you are sure it is right | The account locks for **15 minutes** after 5 failures. Clear it: `docker compose exec bluephish python3 manage.py unlock NAME`. |
| Too many login attempts | The login route is rate-limited to **5 per minute per IP**. Wait a minute. |
| The authenticator code is always rejected | TOTP is a clock, not a password: the phone's time must be right. Turn on automatic time (Android: *Settings → Date & time → Automatic date & time*; iOS: *Settings → General → Date & Time → Set Automatically*). The server accepts ±30 s. |
| Lost the phone with the authenticator | A `global_admin` clears the second factor in **ADMINISTRAÇÃO → Usuários → Resetar MFA**; the next sign-in asks to set it up again. If nobody can sign in, do it from the host: `docker compose exec bluephish python3 manage.py reset-mfa NAME`. |
| Forgot the password | The sign-in screen says to ask a `global_admin` for a reset. With none reachable: `docker compose exec bluephish python3 manage.py reset-password NAME`. |
| **Configurações** (or **Integrações**, **Auditoria**) does not appear in the side menu | Those items only appear for `admin` and `global_admin`, and **Usuários** only for `global_admin`. Ask a `global_admin` to adjust your role, or sign in with a user that has the right role. |

## Mailbox and analysis

| Symptom | Cause and fix |
|---|---|
| No emails listed | The queue lists every unread email whatever the analysis mode, so an empty queue means the mailbox could not be read or holds nothing unread. The queue's status line and `docker compose logs bluephish` name the provider error (for Gmail's daily download cap, see §7.7.1 of the [architecture](../BLUEPHISH_ARCHITECTURE.md)). The analysis mode only changes what the automatic scheduler picks up. |
| No analyzer ran on an analysis | None is enabled, or none supports the observable types found. Check **Integrações → Analisadores**; the header there states how many are on. |
| One analyzer reports nothing while the others work | Its own error travels with the report: `findings[].error` in the `report.json` the disk destination writes, and the analysis log (the live panel, or `docker compose logs bluephish`). A refused key, an expired quota and a 429 all say so verbatim. |
| The LLM contributes nothing to verdicts | Check the log for a warning from `llm_analysis`. Analysis is fail-open: an unreachable model never blocks the pipeline. Remember that on Linux `host.docker.internal` needs an `extra_hosts` entry ([how](faq.md#how-do-i-use-an-ollama-running-on-my-machine-on-linux)). |
| Verdict emails never arrive | Each notice has its own switch in **Configurações → Notificações**, the SMTP server has another in **Configurações → E-mail**, and both must be on. A Suspicious verdict never mails the reporter. Use the **Testar** button: it authenticates without sending. |

## The interface

| Symptom | Cause and fix |
|---|---|
| Opening *Como entregue* is slow for one report | The layout of every email is loaded in the background, page by page, and opens at once when it is ready; its remote images are then fetched on the click, bounded at 20 s. A report the loader has not reached yet is rendered on the click instead, and that render waits its turn for the mailbox behind any polling cycle in progress. The line under the page buttons says how far the loader has got. |
| Rows stay *aguardando carregamento* | The background loader reads ten emails per trip to the mail server and gives way to every click, so on first start a mailbox of a few thousand unread takes a while to fill. Layouts are stored under `docker/vol/thephish_data/rendered` and survive restarts and rebuilds. If the line under the page buttons says the background load is unavailable, that directory is not writable: everything still opens, on the click. |
| Images in *Como entregue* show as "não carregada" | The placeholder says which of three reasons applies: the SSRF guard refused the address, the host never answered, or the file was over the size or time budget. All three are the system working. |

## Optional integrations

These only apply if you run the services described in [integrations](integrations.md).

| Symptom | Cause and fix |
|---|---|
| Bluephish cannot reach TheHive though `localhost:9000` works in the browser | The URL in **Integrações → Tickets** must be `http://thehive:9000`, the Docker service name. Inside the Bluephish container, `localhost` is the container itself. |
| Malicious cases end with *"a exportação para o MISP falhou"* | TheHive was asked to export to MISP but its MISP connector is not enabled. Enable it (see [integrations](../integracoes/thehive.md#exportar-casos-maliciosos-para-o-misp)) or clear the MISP export name on the TheHive card. |

## EOP purge

Setup and use in [Configuration](configuration.md#5-purging-delivered-email). The quoted
messages below are the Portuguese ones, as the server writes them.

| Symptom | Cause and fix |
|---|---|
| The **Expurgar no EOP** button does not show on the case | Your user is neither `admin` nor `global_admin`, or an access profile took the purge action away from it. An analyst never sees it. |
| "O expurgo está desabilitado" when clicking **Consultar** | **Habilitar expurgo** is off, or one of the three credentials is empty, under **Integrações → Bloqueio → Microsoft Defender for Office 365 → Configurar**. Fix it and save. |
| "O Graph recusou a busca (HTTP 403)" | The app lacks the `ThreatHunting.Read.All` application permission, or admin consent. Grant it and run **Testar conexão**. |
| "O Graph recusou a remediação (HTTP 403)" | The app lacks the `SecurityAnalyzedMessage.ReadWrite.All` application permission, or admin consent. |
| "O Defender recusou a remediação por licença", or "Invalid subscription" | The tenant has neither Defender for Office 365 Plan 2 nor Microsoft 365 E5. There is no purge without it. |
| "O tenant não tem as tabelas de e-mail do advanced hunting" | The tenant's advanced hunting has no `EmailEvents`/`EmailUrlInfo`, which also points to a missing Plan 2. |
| "A cota de advanced hunting do tenant se esgotou" | Microsoft limits searches per tenant. The quota renews every 15 minutes; search again later. |
| "A busca alcança só os últimos 30 dias" | Defender keeps 30 days of email events. Shorten the window. |
| The preview shows "≥" and offers no purge | More than 2,000 copies: the list is truncated, and Bluephish does not purge an incomplete list. Use narrower indicators (the exact URL instead of the domain) or a shorter window. |
| An indicator is flagged as broad | It is your organisation's domain, a large provider (`microsoft.com`, `gmail.com`…) or an internal sender. The phishing may mention them on purpose; purging by them deletes legitimate email. Untick it. |
| The purge said "sent" but the email is still in the mailbox | Graph accepts the request and the removal runs later. Follow each batch's link in the Defender portal's **Action Center**. |
| The preview expired | It lasts 15 minutes and belongs to whoever made it. Click **Consultar** again. |
