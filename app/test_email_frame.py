"""O documento do iframe "como foi entregue", servido com CSP própria.

O que estes testes seguram, e por que cada um falharia em silêncio:

* **A CSP do frame.** Ela é o motivo de o documento sair do servidor: um srcdoc
  herdava a CSP do painel, sem 'unsafe-inline' em style-src, e o e-mail aparecia
  em Times, sem cor. Mas ela também é a contenção do conteúdo hostil — sem
  script, sem conexão, imagem só como data URI. Afrouxar um lado ou o outro não
  quebra nada que se veja.
* **O token é de quem o recebeu.** O documento é a marcação de um e-mail
  denunciado; outro analista com o token na mão não abre nada.
* **O payload do cache não é alterado.** `with_frames` recebe o payload que o
  cache quente divide entre todos os analistas; gravar nele o token de um
  entregaria esse token aos outros.

Roda com:  python -m unittest test_email_frame   (a partir de app/)
"""

import unittest

import email_frame


class Clock:
	def __init__(self):
		self.now = 1000.0

	def __call__(self):
		return self.now


def directives(policy):
	parts = [part.strip() for part in policy.split(';') if part.strip()]
	return {part.split()[0]: part.split()[1:] for part in parts}


class APoliticaDoFrame(unittest.TestCase):

	def setUp(self):
		self.policy = directives(email_frame.FRAME_CSP)

	def test_o_estilo_do_email_vale(self):
		self.assertIn("'unsafe-inline'", self.policy['style-src'])

	def test_nada_roda_nem_sai_para_a_rede(self):
		self.assertEqual(["'none'"], self.policy['default-src'])
		self.assertNotIn('script-src', self.policy)
		self.assertNotIn('connect-src', self.policy)
		self.assertEqual(['data:'], self.policy['img-src'])
		self.assertEqual(["'none'"], self.policy['form-action'])
		self.assertEqual(["'none'"], self.policy['base-uri'])

	def test_o_documento_nao_ganha_origem(self):
		# `sandbox` sem valor: aberto fora do iframe, continua sem origem e sem script
		self.assertEqual([], self.policy['sandbox'])

	def test_so_o_proprio_painel_emoldura(self):
		self.assertEqual(["'self'"], self.policy['frame-ancestors'])


class ODocumento(unittest.TestCase):

	def test_carrega_a_folha_e_a_marcacao(self):
		html = email_frame.document('<p style="color:red">oi</p>')
		self.assertTrue(html.startswith('<!doctype html>'))
		self.assertIn('<style>', html)
		self.assertIn('<p style="color:red">oi</p></body></html>', html)
		self.assertIn('<meta name="referrer" content="no-referrer">', html)

	def test_urls_so_aparecem_quando_pedidas(self):
		self.assertIn('<body>', email_frame.document('x'))
		self.assertIn('<body class="show-urls">', email_frame.document('x', urls_visible = True))

	def test_a_regra_do_destino_depende_da_classe(self):
		# Sem a classe, toda mensagem viria com o destino impresso ao lado de cada link
		css = email_frame.FRAME_CSS
		self.assertNotIn('}.bp-link::after', css)
		self.assertIn('body.show-urls .bp-link::after', css)
		self.assertIn('body.show-urls .bp-mismatch', css)

	def test_rotulo_da_imagem_bloqueada_no_idioma(self):
		self.assertIn("content:'imagem remota não carregada · '", email_frame.document('x'))
		self.assertIn("content:'remote image not loaded · '", email_frame.document('x', lang = 'en'))
		# Idioma desconhecido cai no português, nunca no texto cru do parâmetro
		self.assertIn("content:'imagem remota não carregada · '", email_frame.document('x', lang = "x'}"))
		self.assertNotIn('%BLOCKED%', email_frame.document('x'))

	def test_sem_marcacao_sai_documento_vazio(self):
		self.assertIn('<body></body>', email_frame.document(None))


class OCofre(unittest.TestCase):

	def setUp(self):
		self.clock = Clock()
		self.store = email_frame.FrameStore(ttl = 60, max_bytes = 100, clock = self.clock)

	def test_devolve_a_marcacao_a_quem_registrou(self):
		token = self.store.register('ana', '<p>a</p>')
		self.assertEqual('<p>a</p>', self.store.get('ana', token))

	def test_outro_analista_nao_abre(self):
		token = self.store.register('ana', '<p>a</p>')
		self.assertIsNone(self.store.get('bia', token))

	def test_token_desconhecido(self):
		self.assertIsNone(self.store.get('ana', 'nao-existe'))
		self.assertIsNone(self.store.get('ana', None))

	def test_mesma_marcacao_mesmo_token(self):
		first = self.store.register('ana', '<p>a</p>')
		self.assertEqual(first, self.store.register('ana', '<p>a</p>'))
		self.assertNotEqual(first, self.store.register('bia', '<p>a</p>'))

	def test_nada_a_registrar(self):
		self.assertIsNone(self.store.register('ana', ''))
		self.assertIsNone(self.store.register('', '<p>a</p>'))

	def test_vence_com_o_tempo(self):
		token = self.store.register('ana', '<p>a</p>')
		self.clock.now += 61
		self.assertIsNone(self.store.get('ana', token))
		# E o registro seguinte do mesmo conteúdo ganha token novo, não o vencido
		self.assertNotEqual(token, self.store.register('ana', '<p>a</p>'))

	def test_teto_de_bytes_tira_o_mais_velho(self):
		old = self.store.register('ana', 'a' * 60)
		new = self.store.register('ana', 'b' * 60)
		self.assertIsNone(self.store.get('ana', old))
		self.assertEqual('b' * 60, self.store.get('ana', new))

	def test_o_recem_chegado_fica_mesmo_acima_do_teto(self):
		huge = self.store.register('ana', 'c' * 500)
		self.assertEqual('c' * 500, self.store.get('ana', huge))


class ComFrames(unittest.TestCase):

	def setUp(self):
		self.store = email_frame.FrameStore()

	def payload(self):
		return {
			'html': '<p>corpo</p>',
			'attachments': [
				{'name': 'a.html', 'preview': {'kind': 'html', 'html': '<form></form>'}},
				{'name': 'b.png', 'preview': {'kind': 'image', 'src': 'data:image/png;base64,AA=='}},
				{'name': 'c.exe'},
			],
		}

	def test_token_ao_lado_de_cada_marcacao(self):
		out = email_frame.with_frames(self.payload(), self.store, 'ana')
		self.assertEqual('<p>corpo</p>', self.store.get('ana', out['frame']))
		page = out['attachments'][0]['preview']
		self.assertEqual('<form></form>', self.store.get('ana', page['frame']))
		self.assertNotIn('frame', out['attachments'][1]['preview'])
		self.assertEqual({'name': 'c.exe'}, out['attachments'][2])

	def test_nao_altera_o_payload_do_cache(self):
		cached = self.payload()
		email_frame.with_frames(cached, self.store, 'ana')
		self.assertEqual(self.payload(), cached)

	def test_sem_html_sem_token(self):
		out = email_frame.with_frames({'text': 'só texto'}, self.store, 'ana')
		self.assertNotIn('frame', out)

	def test_o_que_nao_e_payload_passa_intacto(self):
		self.assertIsNone(email_frame.with_frames(None, self.store, 'ana'))


try:
	import auth
	import models
	import test_mfa_gate as gate
	import thephish_app
	from test_security_policy import ConfigFile
except Exception:  # sem as dependências da imagem (eventlet, flask...) o teste de rota fica de fora
	thephish_app = None


@unittest.skipIf(thephish_app is None, 'thephish_app precisa da imagem')
class ARota(unittest.TestCase):
	"""/email-frame/<token> na aplicação de verdade.

	O que a rota entrega é a marcação de um e-mail hostil: só a quem a renderizou,
	com a CSP do frame — nunca a do painel, que apagaria o estilo — e sem cache.
	"""

	def setUp(self):
		import os
		import shutil
		import tempfile
		from unittest import mock
		self.directory = tempfile.mkdtemp(prefix = 'bluephish-frame-route-')
		self.addCleanup(shutil.rmtree, self.directory, True)
		previous_db, previous_log = models.DB_PATH, auth.AUDIT_LOG_PATH
		models.DB_PATH = os.path.join(self.directory, 'bluephish.db')
		auth.AUDIT_LOG_PATH = os.path.join(self.directory, 'auth.log')
		models._engine = None
		models._SessionFactory = None
		models.init_db()
		auth._live_sessions.clear()
		config = ConfigFile()
		app = thephish_app.app
		flags = (app.config.get('WTF_CSRF_ENABLED', True), app.config['SESSION_COOKIE_SECURE'], thephish_app.limiter.enabled)
		app.config['WTF_CSRF_ENABLED'] = False
		app.config['SESSION_COOKIE_SECURE'] = False
		thephish_app.limiter.enabled = False
		audit = mock.patch.object(auth, 'audit')
		audit.start()

		def restore():
			audit.stop()
			app.config['WTF_CSRF_ENABLED'], app.config['SESSION_COOKIE_SECURE'], thephish_app.limiter.enabled = flags
			config.close()
			models.DB_PATH, auth.AUDIT_LOG_PATH = previous_db, previous_log
			models._engine = None
			models._SessionFactory = None
		self.addCleanup(restore)

	def signed_in(self, username):
		models.create_user(username, gate.SENHA, models.ROLE_ANALYST)
		client = thephish_app.app.test_client()
		client.post('/api/auth/login', json = {'username': username, 'password': gate.SENHA})
		client.post('/api/auth/mfa/setup')
		db_session = models.get_session()
		try:
			secret = db_session.query(models.User).filter(models.User.username == username).first().mfa_secret
		finally:
			db_session.close()
		self.assertEqual(200, client.post('/api/auth/mfa/activate', json = {'code': gate.code_for(secret)}).status_code)
		return client

	def test_entrega_o_documento_com_a_csp_do_frame(self):
		client = self.signed_in('ana-frame')
		token = thephish_app.email_frames.register('ana-frame', '<p style="color:#c00">Pague agora</p>')
		response = client.get('/email-frame/' + token + '?urls=1')
		self.assertEqual(200, response.status_code)
		self.assertEqual(email_frame.FRAME_CSP, response.headers['Content-Security-Policy'])
		self.assertEqual('SAMEORIGIN', response.headers['X-Frame-Options'])
		self.assertIn('no-store', response.headers.get('Cache-Control', ''))
		body = response.get_data(as_text = True)
		self.assertIn('<body class="show-urls"><p style="color:#c00">Pague agora</p>', body)

	def test_outro_analista_recebe_404(self):
		token = thephish_app.email_frames.register('ana-frame', '<p>da ana</p>')
		client = self.signed_in('bia-frame')
		response = client.get('/email-frame/' + token)
		self.assertEqual(404, response.status_code)
		self.assertNotIn('da ana', response.get_data(as_text = True))

	def test_sem_sessao_nao_entrega(self):
		token = thephish_app.email_frames.register('ana-frame', '<p>da ana</p>')
		response = thephish_app.app.test_client().get('/email-frame/' + token)
		self.assertIn(response.status_code, (302, 401))
		self.assertNotIn('da ana', response.get_data(as_text = True))


if __name__ == '__main__':
	unittest.main()
