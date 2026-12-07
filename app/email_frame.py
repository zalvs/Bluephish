"""The document inside the "as delivered" iframe, served with a policy of its own.

Until December 2026 that document was the iframe's `srcdoc`, built in the
browser. A `srcdoc` document inherits the policy of the page around it, and that
was argued for on purpose: `script-src 'self'` and `img-src 'self' data:` are the
right rules for hostile mail. Then the console's `style-src` lost
'unsafe-inline' (§7.4, the A+ headers), and the inherited policy went with it:
every `style=""` of the message, every `<style>` block and this module's own
stylesheet were refused. Emails rendered in Times on white with no colours, no
layout and no button — the half of a phishing email that does the convincing,
the reason this view exists, gone without an error anywhere.

Loosening the console's policy would have undone the A+ for the sake of one
frame. So the frame gets a document of its own, from its own URL, with a policy
written for exactly this content (`FRAME_CSP`):

* `sandbox` — the document has no origin and can run nothing, even if it were
  ever opened outside the iframe, whose own `sandbox` attribute stays as well;
* `default-src 'none'`, so no script, no frame, no font, no connection;
* `img-src data:` — every image is already a data URI by the time it gets here
  (inline parts and server-fetched remote images, email_render);
* `style-src 'unsafe-inline'` — the one thing the console's policy took away;
* `form-action 'none'`, `base-uri 'none'`, `frame-ancestors 'self'`.

What is served is never markup the browser sent. The render routes register the
markup `email_render` produced (`register`) and hand the interface a token; the
frame route answers only the analyst who registered it. A token is a capability
for a document that was already on that analyst's screen, nothing more.

No eventlet, no libmagic: importable and tested outside the image.
"""

import collections
import hashlib
import secrets
import threading
import time


FRAME_CSP = (
	"sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
	"base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
)

# A document lives as long as the screen that asked for it is likely to stay
# open, and the store never holds more than this many bytes of them together.
# An email with inline images is up to a dozen megabytes of data URIs.
TTL_SECONDS = 2 * 60 * 60
MAX_BYTES = 128 * 1024 * 1024

BLOCKED_LABEL = {
	'pt': 'imagem remota não carregada ·',
	'en': 'remote image not loaded ·',
}

# The email is drawn on white whatever theme the console is in, because "as
# delivered" means as the recipient saw it, and every mail client on earth is
# white here. The rest gives the sanitizer's marks something to look like.
FRAME_CSS = ''.join([
	"html{background:#fff}",
	"body{margin:0;padding:18px;background:#fff;color:#16181d;",
	"font:14px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;",
	"word-break:break-word;overflow-wrap:anywhere}",
	"img{max-width:100%;height:auto}",
	"table{max-width:100%}",
	# Links do not navigate, so they must not look like they would
	"a{color:#0b57d0;text-decoration:underline;cursor:default}",
	# The destination, printed next to the text — only while "Mostrar URLs" is on.
	# Its own background and colour rather than inherited ones: the sender chose
	# what is behind it, and the first version put dark red text on a red
	# call-to-action button, the one place where reading the real URL matters most
	"body.show-urls .bp-link::after{content:attr(data-url);display:inline-block;margin-left:5px;",
	"padding:1px 5px;border-radius:3px;background:#fff;border:1px solid #d7dae0;",
	"font:400 11px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:#3c4043;",
	"text-decoration:none;word-break:break-all;max-width:100%;vertical-align:middle}",
	# The text names one site and the destination is another
	"body.show-urls .bp-mismatch{background:#fdecea;box-shadow:0 0 0 1px #e8a5a0;border-radius:3px}",
	"body.show-urls .bp-mismatch::after{background:#fff;border-color:#dd8e86;color:#a8342a;font-weight:600}",
	# What stands where an image could not be had: the host and the reason, not a
	# hole that looks like an email that never had an image there
	".bp-blocked,.bp-missing{display:inline-block;padding:5px 9px;border-radius:5px;",
	"border:1px dashed #b9bec7;background:#f3f4f6;color:#5f6368;",
	"font:11px/1.3 ui-monospace,SFMono-Regular,Menlo,monospace;max-width:100%}",
	".bp-blocked::before{content:'%BLOCKED% '}",
	".bp-missing{border-style:dotted}",
	# An attached page's form, redrawn as text (email_render._inert_controls)
	".bp-form{display:block;border:1px dashed #d93025;border-radius:6px;padding:8px;margin:6px 0}",
	".bp-form-note{display:block;margin:0 0 6px;color:#a8342a;word-break:break-all;",
	"font:600 11px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace}",
	".bp-field,.bp-button,.bp-hidden{display:table;margin:4px 0;padding:5px 9px;",
	"border-radius:4px;font:12px/1.3 ui-monospace,SFMono-Regular,Menlo,monospace}",
	".bp-field{border:1px solid #9aa0a6;background:#fff;color:#3c4043;min-width:12em}",
	".bp-password{border-color:#d93025}",
	".bp-button{border:1px solid #1a73e8;background:#e8f0fe;color:#174ea6;font-weight:600}",
	".bp-hidden{border:1px dotted #b9bec7;background:#f3f4f6;color:#5f6368}",
])


def document(markup, urls_visible = False, lang = 'pt'):
	"""The whole document for one frame. `markup` is email_render's output."""
	label = BLOCKED_LABEL.get(lang, BLOCKED_LABEL['pt'])
	css = FRAME_CSS.replace('%BLOCKED%', label)
	return ''.join([
		'<!doctype html><html><head><meta charset="utf-8">',
		'<meta name="referrer" content="no-referrer">',
		'<style>', css, '</style></head><body',
		' class="show-urls"' if urls_visible else '',
		'>', markup or '', '</body></html>',
	])


class FrameStore:
	"""Token -> (owner, markup), for documents the server itself produced.

	The same markup registered twice by the same analyst gets the same token, so
	reopening an email does not grow the store. Oldest first out, past the byte
	ceiling or the age limit.
	"""

	def __init__(self, ttl = TTL_SECONDS, max_bytes = MAX_BYTES, clock = time.monotonic):
		self.ttl = ttl
		self.max_bytes = max_bytes
		self.clock = clock
		self._lock = threading.Lock()
		self._entries = collections.OrderedDict()  # token -> (owner, markup, stored, digest)
		self._by_content = {}                      # (owner, digest) -> token
		self._bytes = 0

	def register(self, owner, markup):
		if not owner or not markup:
			return None
		digest = hashlib.sha256(markup.encode('utf-8', 'replace')).hexdigest()
		with self._lock:
			self._expire()
			token = self._by_content.get((owner, digest))
			if token is not None and token in self._entries:
				return token
			token = secrets.token_urlsafe(24)
			self._entries[token] = (owner, markup, self.clock(), digest)
			self._by_content[(owner, digest)] = token
			self._bytes += len(markup)
			self._trim(keep = token)
			return token

	def get(self, owner, token):
		"""The markup, or None — for an unknown, expired or someone else's token."""
		with self._lock:
			self._expire()
			entry = self._entries.get(token)
			if entry is None or entry[0] != owner:
				return None
			return entry[1]

	def _drop(self, token):
		owner, markup, _stored, digest = self._entries.pop(token)
		self._by_content.pop((owner, digest), None)
		self._bytes -= len(markup)

	def _expire(self):
		# Insertion order is age order: a re-registered document keeps its token
		# and its place, so the first entry is always the oldest
		limit = self.clock() - self.ttl
		while self._entries:
			token, entry = next(iter(self._entries.items()))
			if entry[2] >= limit:
				break
			self._drop(token)

	def _trim(self, keep):
		# Never the one just stored: evicting what was asked for to make room for
		# it is not a cache
		for token in list(self._entries):
			if self._bytes <= self.max_bytes:
				return
			if token != keep:
				self._drop(token)


def with_frames(payload, store, owner):
	"""A copy of a render payload with a frame token next to every piece of markup.

	A copy, never the payload itself: the one passed in may be the hot cache's,
	shared by every analyst. `frame` sits next to `html` for the body, and next to
	`preview.html` for each attached page.
	"""
	if not isinstance(payload, dict):
		return payload
	out = dict(payload)
	if out.get('html'):
		out['frame'] = store.register(owner, out['html'])
	if 'attachments' in out:
		attachments = []
		for item in out.get('attachments') or []:
			preview = item.get('preview') if isinstance(item, dict) else None
			if isinstance(preview, dict) and preview.get('kind') == 'html' and preview.get('html'):
				item = dict(item)
				item['preview'] = dict(preview, frame = store.register(owner, preview['html']))
			attachments.append(item)
		out['attachments'] = attachments
	return out
