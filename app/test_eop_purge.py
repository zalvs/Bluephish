"""Tests for the EOP purge (Microsoft Defender for Office 365).

What carries the risk here is not the HTTP call, it is everything that decides
*what* gets removed from other people's mailboxes:

  normalize_iocs()   only url, domain and sender, in the shape the query needs
  resolve_window()   inside the 30 days advanced hunting keeps, or refused —
                     an older window would come back empty and read as "nobody"
  build_query()      every value travels as an escaped KQL literal
  summarize()        real numbers only: an unknown sender is unknown, the
                     monitored mailbox is excluded, quarantined copies are not
                     counted as purgeable, a capped search says so
  PreviewStore       what is purged is exactly what was shown, once, by whom
                     asked, for that case
  remediate()        softDelete only, in batches, one refused batch does not
                     stop the others

The Graph is never reached: `requests` and the token are replaced.

Run with:  python -m unittest test_eop_purge   (from the app/ directory)
"""

import datetime
import unittest
from unittest import mock

import eop_purge as ep
import responders


NOW = datetime.datetime(2026, 12, 7, 12, 0, tzinfo = datetime.timezone.utc)


def row(message, recipient, sender = 'phish@evil.com', location = 'Inbox/folder', subject = 'Fatura', mail_from = ''):
	return {'NetworkMessageId': message, 'RecipientEmailAddress': recipient, 'SenderFromAddress': sender,
		'SenderMailFromAddress': mail_from, 'Subject': subject, 'LatestDeliveryLocation': location,
		'EmailDirection': 'Inbound', 'Timestamp': '2026-12-06T10:00:00Z'}


class Indicators(unittest.TestCase):
	def refuse(self, iocs):
		with self.assertRaises(ep.PurgeError) as caught:
			ep.normalize_iocs(iocs)
		return str(caught.exception)

	def test_only_url_domain_and_sender_are_searched(self):
		for kind, value in (('ip', '203.0.113.9'), ('hash', 'a' * 64), ('filename', 'x.exe'), ('mail_subject', 'Oi')):
			self.refuse([{'type': kind, 'value': value}])

	def test_an_empty_choice_is_refused(self):
		self.refuse([])
		self.refuse(None)

	def test_too_many_indicators_are_refused(self):
		self.refuse([{'type': 'domain', 'value': 'd{0}.com'.format(n)} for n in range(ep.MAX_IOCS + 1)])

	def test_a_control_character_is_refused(self):
		self.refuse([{'type': 'url', 'value': 'https://evil.com/\x00'}])

	def test_a_sender_without_an_at_is_refused(self):
		self.refuse([{'type': 'mail', 'value': 'evil.com'}])

	def test_repeats_collapse_and_a_sender_is_lowercased(self):
		iocs = ep.normalize_iocs([{'type': 'mail', 'value': 'Phish@Evil.com'}, {'type': 'mail', 'value': 'phish@evil.com'},
			{'type': 'domain', 'value': 'Evil.COM'}])
		self.assertEqual([('mail', 'phish@evil.com'), ('domain', 'evil.com')], iocs)


class Window(unittest.TestCase):
	def test_days_count_back_from_now(self):
		start, end = ep.resolve_window(days = 7, now = NOW)
		self.assertEqual(NOW, end)
		self.assertEqual(NOW - datetime.timedelta(days = 7), start)

	def test_days_outside_the_retention_are_refused(self):
		for days in (0, 31, 'x'):
			with self.assertRaises(ep.PurgeError):
				ep.resolve_window(days = days, now = NOW)

	def test_an_explicit_range_is_read_as_utc(self):
		start, end = ep.resolve_window(start = '2026-12-01T00:00:00Z', end = '2026-12-02T00:00:00+00:00', now = NOW)
		self.assertEqual(datetime.datetime(2026, 12, 1, tzinfo = datetime.timezone.utc), start)
		self.assertEqual(datetime.datetime(2026, 12, 2, tzinfo = datetime.timezone.utc), end)

	def test_a_start_older_than_the_retention_is_refused_not_answered_with_zero(self):
		with self.assertRaises(ep.PurgeError) as caught:
			ep.resolve_window(start = '2026-10-01T00:00:00Z', end = '2026-12-01T00:00:00Z', now = NOW)
		self.assertIn('30 dias', str(caught.exception))

	def test_an_inverted_range_is_refused(self):
		with self.assertRaises(ep.PurgeError):
			ep.resolve_window(start = '2026-12-05T00:00:00Z', end = '2026-12-04T00:00:00Z', now = NOW)

	def test_an_end_in_the_future_stops_at_now(self):
		_start, end = ep.resolve_window(start = '2026-12-05T00:00:00Z', end = '2027-01-01T00:00:00Z', now = NOW)
		self.assertEqual(NOW, end)

	def test_a_missing_date_is_refused(self):
		with self.assertRaises(ep.PurgeError):
			ep.resolve_window(start = '', end = '2026-12-04T00:00:00Z', now = NOW)


class Query(unittest.TestCase):
	start = NOW - datetime.timedelta(days = 7)

	def test_a_literal_cannot_break_out_of_its_quotes(self):
		self.assertEqual('"a\\"b\\\\c"', ep.kql_string('a"b\\c'))
		with self.assertRaises(ep.PurgeError):
			ep.kql_string('a\nb')

	def test_a_hostile_url_stays_inside_its_literal(self):
		iocs = ep.normalize_iocs([{'type': 'url', 'value': 'https://evil.com/a"|take(1)'}])
		query = ep.build_query(iocs, self.start, NOW)
		self.assertIn('"https://evil.com/a\\"|take(1)"', query)
		self.assertNotIn('a"|take', query)

	def test_urls_and_domains_are_searched_in_the_url_table(self):
		query = ep.build_query([('url', 'evil.com/login'), ('domain', 'evil.com')], self.start, NOW)
		self.assertIn('EmailUrlInfo', query)
		self.assertIn('"https://evil.com/login"', query)
		self.assertIn('UrlDomain in~ (dynamic(["evil.com"]))', query)
		# Subdomínio entra; um domínio que só termina igual, não
		self.assertIn('UrlDomain endswith ".evil.com"', query)
		self.assertNotIn('SenderFromAddress in~', query)

	def test_a_sender_is_searched_in_from_and_envelope_without_the_url_table(self):
		query = ep.build_query([('mail', 'phish@evil.com')], self.start, NOW)
		self.assertNotIn('EmailUrlInfo', query)
		self.assertIn('SenderFromAddress in~ (dynamic(["phish@evil.com"]))', query)
		self.assertIn('SenderMailFromAddress in~ (dynamic(["phish@evil.com"]))', query)

	def test_one_row_per_copy_inside_the_window_and_one_past_the_cap(self):
		query = ep.build_query([('domain', 'evil.com')], self.start, NOW)
		self.assertIn('datetime(2026-11-30T12:00:00Z)', query)
		self.assertIn('datetime(2026-12-07T12:00:00Z)', query)
		self.assertIn('summarize arg_max(Timestamp, *) by NetworkMessageId, RecipientEmailAddress', query)
		self.assertIn('EmailDirection != "Outbound"', query)
		self.assertIn('take {0}'.format(ep.MAX_COPIES + 1), query)

	def test_url_variants_cover_scheme_and_trailing_slash(self):
		variants = ep.url_variants('evil.com/a/')
		for expected in ('evil.com/a', 'http://evil.com/a/', 'https://evil.com/a'):
			self.assertIn(expected, variants)
		self.assertEqual(['https://evil.com/a', 'https://evil.com/a/'], ep.url_variants('https://evil.com/a'))


class Preview(unittest.TestCase):
	def test_messages_copies_senders_and_recipients_are_counted(self):
		rows = [row('m1', 'Ana@corp.com'), row('m1', 'bia@corp.com'), row('m2', 'ana@corp.com', sender = 'outro@evil.com')]
		preview, copies = ep.summarize(rows)
		self.assertEqual({'messages': 2, 'copies': 3, 'senders': 2, 'unknownSenderMessages': 0, 'recipients': 2},
			preview['affected'])
		self.assertEqual({'address': 'ana@corp.com', 'count': 2}, preview['recipients'][0])
		self.assertEqual(3, len(copies))
		self.assertEqual({'networkMessageId': 'm1', 'recipientEmailAddress': 'ana@corp.com'}, copies[0])

	def test_a_sender_counts_once_per_message_not_per_copy(self):
		preview, _ = ep.summarize([row('m1', 'a@corp.com'), row('m1', 'b@corp.com'), row('m1', 'c@corp.com')])
		self.assertEqual([{'address': 'phish@evil.com', 'count': 1}], preview['senders'])

	def test_an_unknown_sender_is_unknown_not_dropped(self):
		preview, _ = ep.summarize([row('m1', 'a@corp.com', sender = ''), row('m2', 'a@corp.com')])
		self.assertEqual(1, preview['affected']['senders'])
		self.assertEqual(1, preview['affected']['unknownSenderMessages'])
		self.assertEqual({'address': None, 'count': 1}, preview['senders'][-1])

	def test_the_envelope_sender_stands_in_for_an_empty_from(self):
		preview, _ = ep.summarize([row('m1', 'a@corp.com', sender = '', mail_from = 'Bounce@Evil.com')])
		self.assertEqual([{'address': 'bounce@evil.com', 'count': 1}], preview['senders'])

	def test_the_monitored_mailbox_is_excluded_and_said_so(self):
		rows = [row('m1', 'a@corp.com'), row('m1', 'SOC@corp.com')]
		preview, copies = ep.summarize(rows, ['soc@corp.com'])
		self.assertEqual(1, preview['monitoredExcluded'])
		self.assertEqual(['a@corp.com'], [copy['recipientEmailAddress'] for copy in copies])

	def test_copies_outside_a_mailbox_are_shown_apart_and_never_purged(self):
		rows = [row('m1', 'a@corp.com', location = 'Quarantine'), row('m1', 'b@corp.com', location = 'Junk folder'),
			row('m1', 'c@corp.com', location = 'Dropped'), row('m1', 'd@corp.com', location = '')]
		preview, copies = ep.summarize(rows)
		self.assertEqual({'messages': 1, 'copies': 4}, preview['matched'])
		self.assertEqual(2, preview['affected']['copies'])
		self.assertEqual(['b@corp.com', 'd@corp.com'], [copy['recipientEmailAddress'] for copy in copies])
		self.assertEqual([{'location': 'Dropped', 'count': 1}, {'location': 'Quarantine', 'count': 1}], preview['outside'])

	def test_a_row_without_message_or_recipient_is_not_counted(self):
		preview, copies = ep.summarize([row('', 'a@corp.com'), row('m1', ''), 'junk'])
		self.assertEqual(0, preview['matched']['copies'])
		self.assertEqual([], copies)

	def test_a_capped_search_says_so(self):
		rows = [row('m{0}'.format(n), 'a@corp.com') for n in range(4)]
		preview, copies = ep.summarize(rows, limit = 3)
		self.assertTrue(preview['truncated'])
		self.assertEqual(3, len(copies))

	def test_nothing_found_is_a_real_zero(self):
		preview, copies = ep.summarize([])
		self.assertEqual(0, preview['affected']['copies'])
		self.assertFalse(preview['truncated'])
		self.assertEqual([], copies)


class Store(unittest.TestCase):
	def setUp(self):
		self.now = [1000.0]
		self.store = ep.PreviewStore(ttl = 60, capacity = 3, clock = lambda: self.now[0])

	def test_a_token_is_good_once(self):
		token = self.store.put('ana', 'disk:1', {'copies': [1]})
		self.assertEqual({'copies': [1]}, self.store.take(token, 'ana', 'disk:1'))
		self.assertIsNone(self.store.take(token, 'ana', 'disk:1'))

	def test_someone_else_neither_uses_nor_burns_it(self):
		token = self.store.put('ana', 'disk:1', {'copies': [1]})
		self.assertIsNone(self.store.take(token, 'bia', 'disk:1'))
		self.assertIsNone(self.store.take(token, 'ana', 'disk:2'))
		self.assertIsNotNone(self.store.take(token, 'ana', 'disk:1'))

	def test_an_expired_preview_is_gone(self):
		token = self.store.put('ana', 'disk:1', {'copies': [1]})
		self.now[0] += 61
		self.assertIsNone(self.store.take(token, 'ana', 'disk:1'))

	def test_the_store_does_not_grow_without_bound(self):
		tokens = [self.store.put('ana', 'disk:{0}'.format(n), {}) for n in range(5)]
		self.assertLessEqual(len(self.store.items), 3)
		self.assertIsNone(self.store.take(tokens[0], 'ana', 'disk:0'))

	def test_an_unknown_token_is_none(self):
		self.assertIsNone(self.store.take(None, 'ana', 'disk:1'))
		self.assertIsNone(self.store.take('nope', 'ana', 'disk:1'))

	def test_one_person_consulting_in_a_row_does_not_drop_someone_elses_preview(self):
		store = ep.PreviewStore(ttl = 60, capacity = 10, clock = lambda: self.now[0], per_user = 2)
		theirs = store.put('bia', 'disk:9', {'copies': [9]})
		mine = [store.put('ana', 'disk:{0}'.format(n), {}) for n in range(6)]
		self.assertIsNotNone(store.take(theirs, 'bia', 'disk:9'))
		# Só as duas últimas da mesma pessoa continuam valendo
		self.assertIsNone(store.take(mine[0], 'ana', 'disk:0'))
		self.assertIsNotNone(store.take(mine[5], 'ana', 'disk:5'))


class Wide(unittest.TestCase):
	"""O indicador vem de um e-mail escrito por quem atacou: um domínio legítimo
	citado nele vira observável. A tela avisa; estes são os casos do aviso."""

	OWN = ep.own_domains(['soc@corp.com.br', 'triagem@gmail.com'])

	def test_the_organization_domain_comes_from_the_monitored_mailboxes_not_from_a_provider(self):
		self.assertEqual(['corp.com.br'], self.OWN)

	def test_the_organization_domain_and_its_parents_are_wide(self):
		self.assertIn('própria organização', ep.wide_reason('domain', 'corp.com.br', self.OWN))
		self.assertIn('própria organização', ep.wide_reason('domain', 'Corp.com.br.', self.OWN))

	def test_a_big_provider_and_its_parents_are_wide(self):
		self.assertIn('uso amplo', ep.wide_reason('domain', 'microsoft.com', self.OWN))
		self.assertIn('uso amplo', ep.wide_reason('domain', 'com.br', ()))
		# Acima do domínio da organização, o aviso é o dela, que é o mais grave
		self.assertIn('própria organização', ep.wide_reason('domain', 'com.br', self.OWN))

	def test_an_attacker_subdomain_under_a_provider_is_not_wide(self):
		self.assertIsNone(ep.wide_reason('domain', 'evil.azurewebsites.net', self.OWN))
		self.assertIsNone(ep.wide_reason('domain', 'faturas-online.top', self.OWN))

	def test_a_spoofable_internal_sender_is_wide_and_an_outside_one_is_not(self):
		self.assertIn('falsificado', ep.wide_reason('mail', 'diretoria@corp.com.br', self.OWN))
		self.assertIsNone(ep.wide_reason('mail', 'cobranca@faturas-online.top', self.OWN))
		self.assertIsNone(ep.wide_reason('mail', 'golpista@gmail.com', self.OWN))

	def test_a_url_is_specific(self):
		self.assertIsNone(ep.wide_reason('url', 'https://microsoft.com/', self.OWN))


GUID = '11111111-2222-3333-4444-555555555555'


class Config(unittest.TestCase):
	def stored(self):
		return {'enabled': True, 'tenantId': GUID, 'clientId': GUID, 'clientSecret': 's3cr3t'}

	def test_a_blank_secret_keeps_the_stored_one(self):
		config, error = ep.validate_config({'enabled': True, 'tenantId': GUID, 'clientId': GUID, 'clientSecret': ''},
			self.stored())
		self.assertIsNone(error)
		self.assertEqual('s3cr3t', config['clientSecret'])

	def test_the_tenant_goes_into_a_url_so_its_shape_is_checked(self):
		for tenant in ('../common', 'a b', 'x/y'):
			_config, error = ep.validate_config({'tenantId': tenant, 'clientId': GUID}, {})
			self.assertTrue(error, tenant)
		_config, error = ep.validate_config({'tenantId': 'contoso.onmicrosoft.com', 'clientId': GUID}, {})
		self.assertIsNone(error)

	def test_the_client_id_is_a_guid(self):
		_config, error = ep.validate_config({'tenantId': GUID, 'clientId': 'app'}, {})
		self.assertTrue(error)

	def test_enabling_needs_every_credential(self):
		_config, error = ep.validate_config({'enabled': True, 'tenantId': GUID, 'clientId': GUID}, {})
		self.assertIn('obrigatórios', error)

	def test_no_secret_travels_back(self):
		public = ep.public_config(self.stored())
		self.assertNotIn('clientSecret', public)
		self.assertNotIn('s3cr3t', repr(public))
		self.assertTrue(public['hasClientSecret'])
		self.assertTrue(public['configured'])

	def test_the_monitored_mailboxes_come_from_every_provider_shape(self):
		document = {'email_sync': {'m365': {'mailbox': 'SOC@corp.com'}, 'gmail': {'user': 'soc@gmail.com'}},
			'imap': {'user': 'legacy@corp.com'}}
		self.assertEqual(['legacy@corp.com', 'soc@corp.com', 'soc@gmail.com'], ep.monitored_addresses(document))
		self.assertEqual([], ep.monitored_addresses({'imap': {'user': ''}}))
		self.assertEqual([], ep.monitored_addresses(None))


class Messages(unittest.TestCase):
	def test_a_tenant_without_the_email_tables_is_told_about_the_license(self):
		self.assertIn('Plano 2', ep.hunting_failure(400, "Failed to resolve table expression named 'EmailEvents'"))

	def test_a_refused_permission_names_it(self):
		self.assertIn('ThreatHunting.Read.All', ep.hunting_failure(403, ''))
		self.assertIn('SecurityAnalyzedMessage.ReadWrite.All', ep.remediation_failure(403, ''))

	def test_an_invalid_subscription_is_the_license(self):
		self.assertIn('Plano 2', ep.remediation_failure(400, 'Invalid subscription.'))

	def test_only_the_action_center_becomes_a_link(self):
		link = 'https://security.microsoft.com/action-center/history?filters=x'
		self.assertEqual(link, ep.action_center_link(link))
		self.assertEqual('', ep.action_center_link('https://evil.com/'))
		self.assertEqual('', ep.action_center_link('javascript:alert(1)'))
		self.assertEqual('', ep.action_center_link(None))


class Response(object):
	def __init__(self, status, body = None, headers = None):
		self.status_code = status
		self.body = body
		self.headers = headers or {}

	def json(self):
		if self.body is None:
			raise ValueError('no body')
		return self.body


ENTRY = {'enabled': True, 'tenantId': GUID, 'clientId': GUID, 'clientSecret': 's'}


class Graph(unittest.TestCase):
	def setUp(self):
		patcher = mock.patch.object(responders, '_entra_token', return_value = 'tok')
		patcher.start()
		self.addCleanup(patcher.stop)

	def test_remediation_is_soft_delete_in_batches_and_a_refused_batch_does_not_stop_the_rest(self):
		copies = [{'networkMessageId': 'm{0}'.format(n), 'recipientEmailAddress': 'a@corp.com'} for n in range(250)]
		answers = [Response(202, headers = {'Location': 'https://security.microsoft.com/action-center/history?x=1'}),
			Response(403, {'error': {'message': 'Forbidden'}}), Response(202)]
		with mock.patch.object(ep.requests, 'post', side_effect = answers) as post:
			results = ep.remediate(ENTRY, copies, 'BluePhish · caso 7 · expurgo', 'teste')
		self.assertEqual(3, post.call_count)
		bodies = [call.kwargs['json'] for call in post.call_args_list]
		self.assertEqual({'softDelete'}, set(body['action'] for body in bodies))
		self.assertEqual([100, 100, 50], [len(body['analyzedEmails']) for body in bodies])
		self.assertFalse(any(body['remediateSendersCopy'] for body in bodies))
		self.assertEqual('BluePhish · caso 7 · expurgo (1/3)', bodies[0]['displayName'])
		self.assertTrue(all(call.kwargs['allow_redirects'] is False for call in post.call_args_list))
		self.assertEqual([True, False, True], [result['ok'] for result in results])
		self.assertIn('SecurityAnalyzedMessage', results[1]['error'])
		self.assertTrue(results[0]['link'].startswith('https://security.microsoft.com/'))
		self.assertEqual('', results[2]['link'])

	def test_a_redirect_is_refused_not_followed(self):
		with mock.patch.object(ep.requests, 'post', return_value = Response(302, headers = {'Location': 'https://evil.com/'})):
			_rows, error = ep.safely(ep.hunt, ENTRY, 'EmailEvents | take 1')
		self.assertIn('redirecionamento', error)

	def test_hunting_rows_come_back_from_results(self):
		answer = Response(200, {'schema': [], 'results': [row('m1', 'a@corp.com')]})
		with mock.patch.object(ep.requests, 'post', return_value = answer) as post:
			rows = ep.hunt(ENTRY, 'EmailEvents | take 1')
		self.assertEqual('m1', rows[0]['NetworkMessageId'])
		self.assertEqual(ep.HUNTING_URL, post.call_args.args[0])
		self.assertEqual({'Query': 'EmailEvents | take 1'}, post.call_args.kwargs['json'])

	def test_a_network_failure_is_said_in_words(self):
		with mock.patch.object(ep.requests, 'post', side_effect = ep.requests.exceptions.ConnectionError()):
			_rows, error = ep.safely(ep.hunt, ENTRY, 'x')
		self.assertIn('Não foi possível alcançar', error)

	def test_incomplete_credentials_never_call_out(self):
		with mock.patch.object(ep.requests, 'post') as post:
			_rows, error = ep.safely(ep.hunt, {'enabled': True, 'tenantId': GUID}, 'x')
		self.assertIn('incompletas', error)
		post.assert_not_called()


if __name__ == '__main__':
	unittest.main()
