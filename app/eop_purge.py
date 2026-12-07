"""Expurgo de e-mails já entregues — Microsoft Defender for Office 365.

O bloqueio (`responders.py`, destino EOP) age no futuro: a próxima mensagem com
aquele indicador não chega. Este módulo age no passado: tira das caixas as
cópias que já chegaram. São três passos, e os três são cliques de um admin no
detalhe do caso — nenhum é chamado pelo pipeline:

  busca     advanced hunting pelo Graph (`runHuntingQuery`, v1.0), nas tabelas
            EmailEvents e EmailUrlInfo. Uma linha por cópia (mensagem ×
            destinatário), com o remetente e onde a cópia está agora.
  prévia    os números dessa busca, sem arredondar nem completar: quantos
            e-mails, quantas cópias, quais remetentes, quais destinatários. O
            conjunto exato de cópias fica guardado no servidor sob um token.
  expurgo   a remediação do Defender (`analyzedEmails/remediate`, beta) com
            `softDelete`, sobre exatamente as cópias da prévia confirmada.

Decisões que não são óbvias lendo o código:

* **O que se expurga é o que foi mostrado.** A confirmação não refaz a busca:
  ela entrega o token da prévia, e o servidor remedia as cópias guardadas sob
  ele. Uma mensagem que chegou entre a prévia e o clique fica para outra
  prévia, em vez de entrar num expurgo que ninguém viu. O token vale uma vez,
  só para quem o pediu e só para aquele caso.

* **`softDelete`, e só ele.** A cópia vai para Itens Recuperáveis e o admin
  desfaz pelo Defender ("Mover para a Caixa de Entrada"). Apagar de vez não é
  oferecido: um falso positivo aqui some com e-mail legítimo de muita gente.

* **Só indicadores do caso.** A rota confere cada indicador contra os
  observáveis do próprio caso. Sem isso esta tela seria um "apague qualquer
  coisa do tenant" com o nome de um caso na frente.

* **A caixa monitorada fica de fora.** A denúncia encaminhada leva a mesma URL
  e o mesmo remetente; expurgá-la apagaria a evidência na caixa de onde esta
  aplicação lê. As cópias dela são contadas e mostradas como excluídas.

* **"Não sei" não é zero.** Remetente vazio na tabela aparece como
  desconhecido, não some da lista. Uma busca que passou do teto diz "mais de N"
  e não deixa expurgar: um expurgo parcial de uma campanha é pior do que
  nenhum, porque parece completo.

* **Hosts fixos da Microsoft**, como o destino EOP: login.microsoftonline.com e
  graph.microsoft.com. Nenhum endereço aqui é digitado, então nada passa por
  `validate_destination`; redirecionamento é recusado, porque o corpo leva o
  segredo (token) ou a lista de cópias (remediação).

* **30 dias.** É a retenção do advanced hunting. Uma janela mais antiga é
  recusada em vez de devolver zero, que leria como "não chegou a ninguém".

Puro, exceto as funções que chamam o Graph: testado em `test_eop_purge.py`.
"""

import collections
import datetime
import logging
import re
import secrets
import threading
import time
import traceback

import requests

import config_file
import responders


CONFIG_FILE = responders.CONFIG_FILE
CONFIG_SECTION = 'eop_purge'

GRAPH_SCOPE = 'https://graph.microsoft.com/.default'
HUNTING_URL = 'https://graph.microsoft.com/v1.0/security/runHuntingQuery'
# Só existe em beta. A tela e o guia dizem isso; o dia em que sair em v1.0, é
# trocar esta linha
REMEDIATE_URL = 'https://graph.microsoft.com/beta/security/collaboration/analyzedEmails/remediate'
ANALYZED_URL = 'https://graph.microsoft.com/beta/security/collaboration/analyzedEmails'
# O Action Center devolvido no Location. Qualquer outro endereço não vira link
ACTION_CENTER_PREFIX = 'https://security.microsoft.com/'

# Uma consulta de advanced hunting pela API leva até três minutos antes de
# expirar do lado da Microsoft; o tempo de leitura acompanha
HUNTING_TIMEOUT = (10, 200)
HTTP_TIMEOUT = responders.HTTP_TIMEOUT

RETENTION_DAYS = 30
MAX_IOCS = 20
MAX_VALUE_LENGTH = 2048
# Teto de cópias de um expurgo. A busca pede uma a mais para saber se passou
MAX_COPIES = 2000
# Cópias por chamada de remediação. A Microsoft não documenta o limite por
# chamada; 100 fica longe de qualquer teto e cada lote vira uma entrada no
# Action Center
CHUNK_SIZE = 100
# Quantos remetentes, destinatários e assuntos a prévia lista. As contagens são
# sempre do conjunto inteiro
LIST_LIMIT = 50
SUBJECT_LIMIT = 8

PREVIEW_TTL_SECONDS = 15 * 60
MAX_PREVIEWS = 200
# Por pessoa: quem consulta em sequência não derruba a prévia de outro admin
MAX_PREVIEWS_PER_USER = 5

# Domínios de uso amplo. O indicador vem de um e-mail escrito por quem atacou, e
# um phishing que cita microsoft.com ou gmail.com transforma esse domínio num
# observável do caso: expurgar por ele leva e-mail legítimo de muita gente. Não
# é proibido — a prévia mostra os números —, mas a tela avisa antes. Só o
# domínio e os acima dele contam: evil.azurewebsites.net é do atacante
WIDE_DOMAINS = frozenset((
	'microsoft.com', 'office.com', 'office365.com', 'microsoftonline.com', 'sharepoint.com',
	'onmicrosoft.com', 'outlook.com', 'live.com', 'hotmail.com', 'msn.com', 'windows.net',
	'google.com', 'gmail.com', 'googlemail.com', 'googleusercontent.com', 'googleapis.com',
	'youtube.com', 'apple.com', 'icloud.com', 'yahoo.com', 'yahoo.com.br', 'aol.com',
	'amazon.com', 'amazon.com.br', 'amazonaws.com', 'cloudfront.net', 'linkedin.com',
	'facebook.com', 'instagram.com', 'whatsapp.com', 'twitter.com', 'x.com', 'dropbox.com',
	'box.com', 'github.com', 'adobe.com', 'docusign.net', 'docusign.com', 'salesforce.com',
	'zoom.us', 'uol.com.br', 'bol.com.br', 'terra.com.br', 'gov.br'))

ACTION = 'softDelete'

# Os tipos de indicador que a busca entende, e onde cada um é procurado
PURGE_TYPES = ('url', 'domain', 'mail')
TYPE_LABEL = {
	'url': 'URL no e-mail',
	'domain': 'domínio de URL no e-mail',
	'mail': 'remetente'
}

# Onde a cópia já não está numa caixa: não há o que expurgar. O resto — caixa
# de entrada, pastas, lixo eletrônico, itens excluídos, e o que a tabela não
# diz — é candidato
OUTSIDE_MAILBOX = ('quarantine', 'dropped', 'failed', 'on-premises/external', 'blocked')

FIELDS = [
	{'key': 'tenantId', 'label': 'TENANT ID', 'secret': False, 'required': True,
	 'placeholder': '00000000-0000-0000-0000-000000000000'},
	{'key': 'clientId', 'label': 'CLIENT ID', 'secret': False, 'required': True,
	 'placeholder': '00000000-0000-0000-0000-000000000000'},
	{'key': 'clientSecret', 'label': 'CLIENT SECRET', 'secret': True, 'required': True,
	 'help': 'Permissões de aplicativo do Microsoft Graph, com consentimento do administrador: '
		'ThreatHunting.Read.All (busca) e SecurityAnalyzedMessage.ReadWrite.All (expurgo). '
		'Pode ser o mesmo registro de aplicativo do destino EOP, com essas duas permissões a mais.'}
]

GUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
TENANT_DOMAIN = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$')

PurgeError = responders.ResponderError

log = logging.getLogger('eop_purge')


# --------------------------------------------------------------------------- #
# Configuração                                                                 #
# --------------------------------------------------------------------------- #

def default_config():
	config = {'enabled': False}
	for field in FIELDS:
		config[field['key']] = ''
	return config


def load_config(path = CONFIG_FILE):
	"""A configuração gravada, sobre os padrões. Arquivo ilegível vale desligado."""
	config = default_config()
	try:
		stored = config_file.read(path).get(CONFIG_SECTION) or {}
	except Exception:
		return config
	if not isinstance(stored, dict):
		return config
	for key in config:
		if key in stored:
			config[key] = stored[key]
	config['enabled'] = bool(config['enabled'])
	return config


def save_config(config, path = CONFIG_FILE):
	document = config_file.read(path)
	document[CONFIG_SECTION] = config
	config_file.write(document, path)


def configured(config):
	return all(str(config.get(field['key']) or '').strip() for field in FIELDS if field['required'])


def public_config(config):
	"""A configuração como o navegador pode vê-la: o segredo nunca volta."""
	return {
		'enabled': bool(config.get('enabled')),
		'tenantId': config.get('tenantId', ''),
		'clientId': config.get('clientId', ''),
		'hasClientSecret': bool(config.get('clientSecret')),
		'configured': configured(config)
	}


def validate_config(submitted, stored):
	"""(configuração, erro) para o que veio do formulário.

	Segredo em branco mantém o gravado, como em todo formulário desta aplicação.
	O tenant entra no caminho da URL de login: só GUID ou domínio.
	"""
	submitted = submitted if isinstance(submitted, dict) else {}
	stored = stored or default_config()
	config = {'enabled': bool(submitted.get('enabled', False))}
	for field in FIELDS:
		key = field['key']
		value = submitted.get(key, '')
		value = '' if value is None else str(value).strip()
		if value == '' and (field['secret'] or key not in submitted):
			value = str(stored.get(key, '') or '')
		config[key] = value

	if config['tenantId'] and not (GUID.match(config['tenantId']) or TENANT_DOMAIN.match(config['tenantId'])):
		return None, 'Tenant ID precisa ser o GUID do diretório ou o domínio inicial (contoso.onmicrosoft.com).'
	if config['clientId'] and not GUID.match(config['clientId']):
		return None, 'Client ID precisa ser o GUID do registro de aplicativo.'
	if config['enabled'] and not configured(config):
		return None, 'Tenant ID, client ID e client secret são obrigatórios para habilitar o expurgo.'
	return config, None


def monitored_addresses(document):
	"""Os endereços das caixas que esta aplicação lê — ficam fora do expurgo.

	Lê as três formas de configuração que `email_provider.create_provider`
	aceita, sem importá-lo (ele só carrega dentro da imagem).
	"""
	document = document if isinstance(document, dict) else {}
	sync = document.get('email_sync') or {}
	found = [
		(sync.get('m365') or {}).get('mailbox'),
		(sync.get('gmail') or {}).get('user'),
		(document.get('imap') or {}).get('user')
	]
	return sorted(set(str(value).strip().lower() for value in found
		if value and '@' in str(value)))


def own_domains(monitored):
	"""Os domínios da organização, tirados das caixas monitoradas.

	Uma caixa num provedor de uso amplo (soc@gmail.com) não faz do gmail.com o
	domínio da organização: ele já é avisado como amplo.
	"""
	found = set()
	for address in monitored or ():
		domain = str(address).rsplit('@', 1)[-1].strip().lower().rstrip('.')
		if domain and domain not in WIDE_DOMAINS:
			found.add(domain)
	return sorted(found)


def _covers(value, domain):
	"""Se procurar por `value` pega o `domain`: o próprio, ou um acima dele."""
	return domain == value or domain.endswith('.' + value)


def wide_reason(kind, value, own = ()):
	"""Por que um indicador pegaria e-mail legítimo de muita gente, ou None.

	Avisa, não recusa: o expurgo continua possível, e a prévia mostra quanto
	ele levaria. URL fica de fora — um endereço com caminho é específico.
	"""
	text = str(value or '').strip().lower().rstrip('.')
	if kind == 'domain':
		if any(_covers(text, domain) for domain in own):
			return 'é o domínio da própria organização: pega o e-mail interno com links para ele'
		if any(_covers(text, domain) for domain in WIDE_DOMAINS):
			return 'é um domínio de uso amplo: pega e-mail legítimo com links para ele'
	if kind == 'mail' and '@' in text:
		domain = text.rsplit('@', 1)[1]
		if any(domain == own_domain for own_domain in own):
			return 'é um remetente da própria organização: o From pode ter sido falsificado, e o expurgo leva os e-mails legítimos dele'
	return None


# --------------------------------------------------------------------------- #
# Indicadores e janela                                                         #
# --------------------------------------------------------------------------- #

def _has_control(text):
	return any(ord(char) < 32 or ord(char) == 127 for char in text)


def normalize_iocs(iocs):
	"""[(tipo, valor)] validados e sem repetição, ou levanta PurgeError.

	A forma de cada valor é a mesma que o bloqueio exige (`normalize_target`),
	mais o que a consulta precisa: nada de caractere de controle, e um tamanho
	que caiba numa linha de KQL.
	"""
	if not isinstance(iocs, list) or not iocs:
		raise PurgeError('Escolha ao menos um indicador.')
	if len(iocs) > MAX_IOCS:
		raise PurgeError('No máximo {0} indicadores por busca.'.format(MAX_IOCS))

	seen = []
	for item in iocs:
		if not isinstance(item, dict):
			raise PurgeError('Indicador em formato inválido.')
		raw_type = str(item.get('type', '') or '').strip().lower()
		if raw_type not in PURGE_TYPES:
			raise PurgeError('A busca não procura indicadores do tipo {0}.'.format(raw_type or '(vazio)'))
		value = str(item.get('value', '') or '')
		if len(value) > MAX_VALUE_LENGTH or _has_control(value):
			raise PurgeError('O indicador precisa ser um valor único, de até {0} caracteres.'.format(MAX_VALUE_LENGTH))
		target_type, value = responders.normalize_target(raw_type, value)
		if target_type == 'mail':
			value = value.lower()
		pair = (target_type, value)
		if pair not in seen:
			seen.append(pair)
	return seen


def _utc(moment):
	if moment.tzinfo is None:
		return moment.replace(tzinfo = datetime.timezone.utc)
	return moment.astimezone(datetime.timezone.utc)


def _parse_instant(text):
	text = str(text or '').strip()
	if not text:
		raise PurgeError('Informe o início e o fim da busca.')
	try:
		return _utc(datetime.datetime.fromisoformat(text.replace('Z', '+00:00')))
	except ValueError:
		raise PurgeError('Data inválida: {0}.'.format(text[:40]))


def resolve_window(days = None, start = None, end = None, now = None):
	"""(início, fim) em UTC, dentro dos 30 dias que o advanced hunting guarda.

	Ou `days` (1 a 30, contando de agora), ou `start` e `end` em ISO 8601.
	"""
	now = _utc(now or datetime.datetime.now(datetime.timezone.utc))
	if days not in (None, ''):
		try:
			days = int(days)
		except (TypeError, ValueError):
			raise PurgeError('O período precisa ser um número de dias.')
		if days < 1 or days > RETENTION_DAYS:
			raise PurgeError('O período vai de 1 a {0} dias.'.format(RETENTION_DAYS))
		return now - datetime.timedelta(days = days), now

	begin = _parse_instant(start)
	finish = _parse_instant(end)
	if finish > now:
		finish = now
	if begin >= finish:
		raise PurgeError('O início da busca precisa ser anterior ao fim.')
	if begin < now - datetime.timedelta(days = RETENTION_DAYS):
		raise PurgeError('A busca alcança só os últimos {0} dias: é o que o advanced hunting do '
			'Defender guarda. Mensagens mais antigas não aparecem nela.'.format(RETENTION_DAYS))
	return begin, finish


# --------------------------------------------------------------------------- #
# A consulta                                                                   #
# --------------------------------------------------------------------------- #

def kql_string(value):
	"""Um literal de string KQL. O valor já passou por `normalize_iocs`."""
	text = str(value)
	if _has_control(text):
		raise PurgeError('Caractere de controle num indicador.')
	return '"' + text.replace('\\', '\\\\').replace('"', '\\"') + '"'


def kql_datetime(moment):
	return 'datetime({0})'.format(_utc(moment).strftime('%Y-%m-%dT%H:%M:%SZ'))


def url_variants(value):
	"""As grafias com que a mesma URL pode estar na tabela.

	EmailUrlInfo guarda a URL inteira, com esquema. O observável pode ter vindo
	sem esquema ou com a barra final de outro jeito; casar só a grafia exata
	deixaria de fora a cópia que o analista está vendo no caso.
	"""
	text = value.strip()
	bases = [text] if '://' in text else [text, 'http://' + text, 'https://' + text]
	variants = []
	for base in bases:
		for candidate in (base, base.rstrip('/'), base.rstrip('/') + '/'):
			if candidate and candidate not in variants:
				variants.append(candidate)
	return variants


def _list(values):
	return 'dynamic([' + ', '.join(kql_string(value) for value in values) + '])'


def build_query(iocs, start, end, limit = MAX_COPIES + 1):
	"""O KQL da busca. Puro: é a parte que os testes fixam.

	URL e domínio são procurados em EmailUrlInfo (corpo, assunto e anexo); o
	domínio casa também os subdomínios. Remetente é procurado no From e no
	envelope (MAIL FROM). Uma linha por cópia: `arg_max` pega o registro mais
	recente de cada mensagem × destinatário, que é o que diz onde a cópia está.
	"""
	urls = [variant for kind, value in iocs if kind == 'url' for variant in url_variants(value)]
	domains = [value for kind, value in iocs if kind == 'domain']
	senders = [value for kind, value in iocs if kind == 'mail']
	if not (urls or domains or senders):
		raise PurgeError('Escolha ao menos um indicador.')

	lines = [
		'let since = {0};'.format(kql_datetime(start)),
		'let until = {0};'.format(kql_datetime(end))
	]
	matches = []
	if urls or domains:
		url_terms = []
		if urls:
			url_terms.append('Url in~ ({0})'.format(_list(urls)))
		if domains:
			url_terms.append('UrlDomain in~ ({0})'.format(_list(domains)))
			url_terms.extend('UrlDomain endswith {0}'.format(kql_string('.' + domain)) for domain in domains)
		lines.extend([
			'let by_url = EmailUrlInfo',
			'| where Timestamp between (since .. until)',
			'| where ' + ' or '.join(url_terms),
			'| distinct NetworkMessageId;'
		])
		matches.append('NetworkMessageId in (by_url)')
	if senders:
		matches.append('SenderFromAddress in~ ({0})'.format(_list(senders)))
		matches.append('SenderMailFromAddress in~ ({0})'.format(_list(senders)))

	lines.extend([
		'EmailEvents',
		'| where Timestamp between (since .. until)',
		# A cópia de quem enviou para fora não está numa caixa do tenant
		'| where EmailDirection != "Outbound"',
		'| where ' + ' or '.join(matches),
		'| summarize arg_max(Timestamp, *) by NetworkMessageId, RecipientEmailAddress',
		'| project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, '
			'SenderMailFromAddress, Subject, LatestDeliveryLocation, EmailDirection',
		'| take {0}'.format(int(limit))
	])
	return '\n'.join(lines)


# --------------------------------------------------------------------------- #
# A prévia                                                                     #
# --------------------------------------------------------------------------- #

def _text(value):
	text = str(value or '').strip()
	return text or None


def location_class(location):
	"""('mailbox' ou 'outside', rótulo) para o LatestDeliveryLocation de uma cópia."""
	label = _text(location)
	if label is None:
		return 'mailbox', None
	lowered = label.lower()
	if any(lowered.startswith(prefix) for prefix in OUTSIDE_MAILBOX):
		return 'outside', label
	return 'mailbox', label


def _ranked(counter, limit):
	"""[{address, count}] do maior para o menor; `None` (desconhecido) por último."""
	known = sorted(((key, count) for key, count in counter.items() if key is not None),
		key = lambda item: (-item[1], item[0]))
	rows = [{'address': key, 'count': count} for key, count in known[:limit]]
	if None in counter:
		rows.append({'address': None, 'count': counter[None]})
	return rows


def _sender_of(row):
	sender = _text(row.get('SenderFromAddress')) or _text(row.get('SenderMailFromAddress'))
	return sender.lower() if sender else None


def summarize(rows, monitored = (), limit = MAX_COPIES):
	"""A prévia a partir das linhas da busca. Pura.

	Devolve (prévia, cópias a expurgar). As contagens de remetente e
	destinatário são de quem será afetado — as cópias que ainda estão numa
	caixa. As que estão em quarentena ou foram barradas aparecem à parte, por
	local; as da caixa monitorada, como excluídas.
	"""
	monitored = set(address.lower() for address in monitored or ())
	truncated = len(rows) > limit
	rows = rows[:limit]

	matched_messages = set()
	matched_copies = 0
	excluded = 0
	outside = collections.Counter()
	copies = []
	senders_by_message = {}
	subject_by_message = {}
	recipients = collections.Counter()

	for row in rows:
		if not isinstance(row, dict):
			continue
		message_id = _text(row.get('NetworkMessageId'))
		recipient = _text(row.get('RecipientEmailAddress'))
		if message_id is None or recipient is None:
			# Sem os dois não há o que remediar, e a cópia não é contada como se fosse
			continue
		recipient = recipient.lower()
		if recipient in monitored:
			excluded += 1
			continue
		matched_messages.add(message_id)
		matched_copies += 1
		where, label = location_class(row.get('LatestDeliveryLocation'))
		if where == 'outside':
			outside[label] += 1
			continue
		copies.append({'networkMessageId': message_id, 'recipientEmailAddress': recipient})
		recipients[recipient] += 1
		if message_id not in senders_by_message:
			senders_by_message[message_id] = _sender_of(row)
			subject_by_message[message_id] = _text(row.get('Subject'))

	senders = collections.Counter(senders_by_message.values())
	subjects = collections.Counter(subject_by_message.values())
	preview = {
		'matched': {'messages': len(matched_messages), 'copies': matched_copies},
		'affected': {
			'messages': len(senders_by_message),
			'copies': len(copies),
			'senders': len([key for key in senders if key is not None]),
			'unknownSenderMessages': senders.get(None, 0),
			'recipients': len(recipients)
		},
		'senders': _ranked(senders, LIST_LIMIT),
		'recipients': _ranked(recipients, LIST_LIMIT),
		'subjects': [{'subject': key, 'count': count}
			for key, count in sorted(subjects.items(), key = lambda item: (-item[1], item[0] or ''))[:SUBJECT_LIMIT]],
		'outside': [{'location': key, 'count': count}
			for key, count in sorted(outside.items(), key = lambda item: (-item[1], item[0]))],
		'monitoredExcluded': excluded,
		'truncated': truncated,
		'limit': limit
	}
	return preview, copies


class PreviewStore(object):
	"""As cópias de cada prévia, até a confirmação. Um token vale uma vez.

	Em memória, como `email_frame.FrameStore`: um processo serve o painel. Uma
	prévia perdida num reinício só pede outra busca.
	"""

	def __init__(self, ttl = PREVIEW_TTL_SECONDS, capacity = MAX_PREVIEWS, clock = time.time,
			per_user = MAX_PREVIEWS_PER_USER):
		self.ttl = ttl
		self.capacity = capacity
		self.per_user = max(1, per_user)
		self.clock = clock
		self.lock = threading.Lock()
		self.items = collections.OrderedDict()

	def _prune(self, now):
		for token in [token for token, item in self.items.items() if item['expires'] <= now]:
			del self.items[token]
		while len(self.items) >= self.capacity:
			self.items.popitem(last = False)

	def put(self, username, case_ref, record):
		token = secrets.token_urlsafe(24)
		with self.lock:
			now = self.clock()
			self._prune(now)
			# A prévia mais antiga da mesma pessoa cede lugar; a dos outros não
			mine = [key for key, item in self.items.items() if item['username'] == username]
			for key in mine[:max(0, len(mine) - self.per_user + 1)]:
				del self.items[key]
			self.items[token] = {'expires': now + self.ttl, 'username': username,
				'caseRef': case_ref, 'record': record}
		return token

	def take(self, token, username, case_ref):
		"""O registro da prévia, retirado do cofre; None se não for de quem pede.

		Um token de outra pessoa ou de outro caso não é consumido: quem o
		apresentou não pode, errando de propósito, invalidar a prévia alheia.
		"""
		with self.lock:
			item = self.items.get(str(token or ''))
			if item is None:
				return None
			if item['username'] != username or item['caseRef'] != case_ref:
				return None
			del self.items[token]
			if item['expires'] <= self.clock():
				return None
			return item['record']


previews = PreviewStore()


# --------------------------------------------------------------------------- #
# Chamadas ao Graph                                                            #
# --------------------------------------------------------------------------- #

def _graph_error(response):
	try:
		body = response.json()
	except ValueError:
		return ''
	if not isinstance(body, dict):
		return ''
	error = body.get('error') or {}
	if isinstance(error, dict):
		return str(error.get('message') or error.get('code') or '')
	return str(error)


def _token(entry):
	if not configured(entry):
		raise PurgeError('Credenciais do expurgo incompletas.')
	return responders._entra_token(entry, GRAPH_SCOPE)


def _post(url, token, body, timeout):
	return responders._refuse_redirect(requests.post(url,
		headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json; charset=utf-8',
			'Accept': 'application/json'},
		json = body, timeout = timeout, allow_redirects = False), 'O Microsoft Graph')


def hunting_failure(status, message):
	"""A frase para o analista a partir da recusa do advanced hunting. Pura."""
	lowered = (message or '').lower()
	if status in (401, 403):
		return ('O Graph recusou a busca (HTTP {0}). O aplicativo precisa da permissão de aplicativo '
			'ThreatHunting.Read.All com consentimento do administrador.'.format(status))
	if status == 429:
		return ('A cota de advanced hunting do tenant se esgotou. Ela se renova a cada 15 minutos; '
			'tente de novo depois disso.')
	if 'emailevents' in lowered or 'emailurlinfo' in lowered or 'failed to resolve' in lowered:
		return ('O tenant não tem as tabelas de e-mail do advanced hunting (EmailEvents, EmailUrlInfo). '
			'Elas vêm com o Microsoft Defender for Office 365 Plano 2.')
	return 'O advanced hunting recusou a busca (HTTP {0}){1}'.format(
		status, ': ' + message[:300] if message else '.')


def hunt(entry, query):
	"""As linhas de uma consulta de advanced hunting, ou levanta PurgeError."""
	response = _post(HUNTING_URL, _token(entry), {'Query': query}, HUNTING_TIMEOUT)
	if response.status_code >= 400:
		raise PurgeError(hunting_failure(response.status_code, _graph_error(response)))
	try:
		body = response.json()
	except ValueError:
		raise PurgeError('O advanced hunting devolveu uma resposta que não é JSON.')
	results = body.get('results') if isinstance(body, dict) else None
	if not isinstance(results, list):
		raise PurgeError('O advanced hunting não devolveu resultados.')
	return results


def remediation_failure(status, message):
	"""A frase para o analista a partir da recusa da remediação. Pura."""
	lowered = (message or '').lower()
	if 'subscription' in lowered or 'license' in lowered:
		return ('O Defender recusou a remediação por licença: ela exige o Microsoft Defender for '
			'Office 365 Plano 2.')
	if status in (401, 403):
		return ('O Graph recusou a remediação (HTTP {0}). O aplicativo precisa da permissão de '
			'aplicativo SecurityAnalyzedMessage.ReadWrite.All com consentimento do administrador.'.format(status))
	if status == 429:
		return 'O Graph limitou as chamadas de remediação (HTTP 429). Tente de novo em alguns minutos.'
	return 'O Defender recusou a remediação (HTTP {0}){1}'.format(
		status, ': ' + message[:300] if message else '.')


def action_center_link(location):
	"""O Location da remediação, se for mesmo o Action Center; senão vazio."""
	text = str(location or '').strip()
	return text if text.startswith(ACTION_CENTER_PREFIX) else ''


def chunks(items, size = CHUNK_SIZE):
	return [items[index:index + size] for index in range(0, len(items), size)]


def _send_batch(token, body):
	"""{ok, link, error} de um lote. Nunca levanta."""
	try:
		response = _post(REMEDIATE_URL, token, body, HTTP_TIMEOUT)
	except PurgeError as error:
		return {'ok': False, 'link': '', 'error': str(error)}
	except requests.exceptions.Timeout:
		return {'ok': False, 'link': '',
			'error': 'O Graph não respondeu dentro do tempo limite; confira no Action Center se o lote chegou.'}
	except requests.exceptions.ConnectionError:
		return {'ok': False, 'link': '', 'error': 'Não foi possível alcançar o Microsoft Graph.'}
	except Exception:
		log.error('remediation batch failed: %s', traceback.format_exc())
		return {'ok': False, 'link': '', 'error': 'O Graph devolveu uma resposta inesperada.'}
	if response.status_code in (200, 201, 202):
		return {'ok': True, 'link': action_center_link(response.headers.get('Location')), 'error': ''}
	return {'ok': False, 'link': '', 'error': remediation_failure(response.status_code, _graph_error(response))}


def remediate(entry, copies, display_name, description):
	"""Envia as cópias ao Defender em lotes. Uma linha de resultado por lote.

	Só o token pode levantar. Um lote recusado não impede os seguintes, e o
	analista precisa ver quais foram e quais não foram.
	"""
	token = _token(entry)
	batches = chunks(copies)
	results = []
	for number, batch in enumerate(batches, start = 1):
		name = display_name if len(batches) == 1 else '{0} ({1}/{2})'.format(display_name, number, len(batches))
		outcome = _send_batch(token, {
			'displayName': name[:200],
			'description': description[:1000],
			'severity': 'medium',
			'action': ACTION,
			'remediateSendersCopy': False,
			'analyzedEmails': batch
		})
		outcome.update({'batch': number, 'copies': len(batch)})
		results.append(outcome)
	return results


def probe(entry):
	"""Confere credencial, licença e as duas permissões sem remediar nada."""
	rows = hunt(entry, 'EmailEvents | where Timestamp > ago(1d) | summarize Total = count()')
	total = rows[0].get('Total') if rows and isinstance(rows[0], dict) else None
	now = datetime.datetime.now(datetime.timezone.utc)
	response = responders._refuse_redirect(requests.get(ANALYZED_URL,
		headers = {'Authorization': 'Bearer ' + _token(entry), 'Accept': 'application/json'},
		params = {'startTime': (now - datetime.timedelta(days = 1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
			'endTime': now.strftime('%Y-%m-%dT%H:%M:%SZ'), '$top': '1'},
		timeout = HTTP_TIMEOUT, allow_redirects = False), 'O Microsoft Graph')
	if response.status_code >= 400:
		raise PurgeError(remediation_failure(response.status_code, _graph_error(response)))
	events = ('{0} evento(s) de e-mail nas últimas 24 h'.format(total) if total is not None
		else 'contagem de eventos não informada')
	return 'advanced hunting respondeu ({0}) · API de remediação do Defender acessível'.format(events)


def safely(call, *args):
	"""(resultado, erro) de uma chamada ao Graph, com as falhas de rede ditas em português."""
	try:
		return call(*args), None
	except PurgeError as error:
		return None, str(error)
	except requests.exceptions.Timeout:
		return None, 'O Microsoft Graph não respondeu dentro do tempo limite.'
	except requests.exceptions.ConnectionError:
		return None, 'Não foi possível alcançar o Microsoft Graph.'
	except Exception:
		log.error('%s failed: %s', getattr(call, '__name__', 'call'), traceback.format_exc())
		return None, 'O Microsoft Graph devolveu uma resposta inesperada.'
