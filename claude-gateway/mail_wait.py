"""Wait for new mail without spending model time.

An assistant that waits for letters should not search the mailbox on a timer: every check wakes the model.
Instead `begin_mail_subscription` returns a reusable URL. A watcher script on the assistant's computer
keeps a long poll open (`curl URL?minutes=50`); the gateway checks the folders with plain code and the
request returns as soon as a letter passes the subscription's rules (or at the end of `minutes`).
`begin_mail_wait` is the one-shot form of the same thing.

* Cursors are IMAP UIDs per folder, kept on the server together with UIDVALIDITY. If the server
  renumbers a folder (new UIDVALIDITY) the cursor restarts at the newest letter and the answer says so.
* Rules filter on the server: subject, sender (address or domain), text and attachment names. A letter
  that does not pass does not end the wait; it is listed in `skipped` with the reason.
* Folders are read with EXAMINE and BODY.PEEK: nothing is marked as read, nothing is changed.
* All running waits share one poller: one IMAP STATUS per folder every POLL_SECONDS, whatever the
  number of waits. Letters are fetched only when UIDNEXT moved.
* The secret in the URL is the authorization and is kept only as SHA-256. Subscriptions are saved
  in the private directory and survive restarts; one-shot waits live in memory.
* The subscription file has the same fields as the Telegram connector's, so the same watchdog
  (subscription_watchdog.py) can alert when nobody listens (`alert_after_minutes`).
"""
from __future__ import annotations

import asyncio
import base64
import email
import email.header
from email import policy
from email.utils import getaddresses, parseaddr
import hashlib
import hmac
import html
import imaplib
import json
from pathlib import Path
import re
import secrets
import threading
import time
from urllib.parse import parse_qs

POLL_SECONDS = 30
TICK_SECONDS = 10
KEEPALIVE_SECONDS = 20
MAX_WAIT_MINUTES = 360
MAX_SUBSCRIPTION_HOURS = 168
MAX_ACTIVE = 100
MAX_FOLDERS = 10
CLAIM_SECONDS = 900
FETCH_LIMIT = 20
SKIPPED_LIMIT = 100
FULL_FETCH_BYTES = 4 * 1024 * 1024
PARTIAL_TEXT_BYTES = 256 * 1024
TEXT_LIMIT = 50_000
SNIPPET = 600
WAIT_PATH = re.compile(r'/wait/([0-9a-f]{32})/([A-Za-z0-9_-]{32,64})')
RULES_ID = re.compile(r'[A-Za-z0-9_-]{1,40}')
RULE_LISTS = ('include', 'include_strong', 'exclude')
RULE_SENDERS = ('wake_senders', 'exclude_senders')
RULE_KEYS = {'mode', *RULE_LISTS, *RULE_SENDERS}
FIELDS = ('subject', 'from', 'text', 'file')
RULES_FORMAT = (
    'rules = {"default": {rule}, "folders": {"<folder>": {rule}}, "note": "..."}. A folder rule overrides the '
    'default key by key. rule keys: mode "all" (any new letter wakes, default) | "filter"; '
    'wake_senders: addresses or domains ("ivanov@x.ru", "@x.ru" or "x.ru", subdomains included) that always '
    'wake; exclude_senders: addresses or domains that never wake (checked after wake_senders); include: terms '
    'that wake; include_strong: terms that wake even if an exclude term is present; exclude: stop terms. '
    'A term is a case-insensitive substring (ё = е, any dash = -) of subject, sender, text and attachment '
    'names; prefix "subject:", "from:", "text:" or "file:" limits it to one field; "re:" (after the field '
    'prefix, if any) makes it a regular expression, e.g. "subject:re:^акт". Order: wake_senders, '
    'exclude_senders, include_strong, exclude, include.')


class WaitRejected(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


# ---- rules ----

def normalize(text):
    text = (text or '').lower().replace('ё', 'е')
    text = re.sub('[‐-―−]', '-', text)
    return re.sub(r'\s+', ' ', text)


def split_term(term):
    """(field or None, pattern string, is_regex)"""
    field = None
    head, sep, rest = term.partition(':')
    if sep and head in FIELDS:
        field, term = head, rest
    if term.startswith('re:'):
        return field, term[3:], True
    return field, term, False


def _terms(value, where):
    if not isinstance(value, list) or len(value) > 500:
        raise ValueError(f'{where} must be a list of at most 500 strings')
    out = []
    for term in value:
        if not isinstance(term, str) or not term.strip() or len(term) > 200:
            raise ValueError(f'{where}: every term must be a non-empty string of at most 200 characters')
        _, pattern, regex = split_term(term)
        if not pattern.strip():
            raise ValueError(f'{where}: empty term {term!r}')
        if regex:
            try:
                re.compile(pattern, re.I)
            except re.error as error:
                raise ValueError(f'{where}: bad regular expression {term!r}: {error}') from None
        out.append(term)
    return out


def _senders(value, where):
    if not isinstance(value, list) or len(value) > 500:
        raise ValueError(f'{where} must be a list of at most 500 addresses or domains')
    out = []
    for item in value:
        clean = item.strip().lower() if isinstance(item, str) else ''
        if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+|@?[^\s@]+\.[^\s@]+', clean):
            raise ValueError(f'{where}: {item!r} is not an address or a domain')
        out.append(clean)
    return out


def _rule(value, where):
    if not isinstance(value, dict):
        raise ValueError(f'{where} must be an object')
    unknown = set(value) - RULE_KEYS
    if unknown:
        raise ValueError(f'{where}: unknown keys {sorted(unknown)}. {RULES_FORMAT}')
    rule = {}
    if 'mode' in value:
        if value['mode'] not in ('all', 'filter'):
            raise ValueError(f'{where}.mode must be "all" or "filter"')
        rule['mode'] = value['mode']
    for key in RULE_LISTS:
        if key in value:
            rule[key] = _terms(value[key], f'{where}.{key}')
    for key in RULE_SENDERS:
        if key in value:
            rule[key] = _senders(value[key], f'{where}.{key}')
    return rule


def validate_rules(rules):
    """Check a rules object and return it in canonical form."""
    if rules is None:
        return None
    if not isinstance(rules, dict) or set(rules) - {'default', 'folders', 'note'}:
        raise ValueError(RULES_FORMAT)
    out = {'default': _rule(rules.get('default') or {}, 'default'), 'folders': {}}
    folders = rules.get('folders') or {}
    if not isinstance(folders, dict) or len(folders) > 50:
        raise ValueError('folders must be an object {"<folder>": rule}, at most 50 folders')
    for folder, rule in folders.items():
        out['folders'][str(folder)] = _rule(rule, f'folders.{folder}')
    if isinstance(rules.get('note'), str):
        out['note'] = rules['note'][:2000]
    if len(json.dumps(out, ensure_ascii=False)) > 100_000:
        raise ValueError('rules are too large (100 KB at most)')
    return out


def sender_match(address, patterns):
    address = (address or '').lower()
    domain = address.rpartition('@')[2]
    for pattern in patterns:
        if '@' in pattern and not pattern.startswith('@'):
            if address == pattern:
                return pattern
        else:
            want = pattern.lstrip('@')
            if domain == want or domain.endswith('.' + want):
                return pattern
    return None


class Rule:
    def __init__(self, rule):
        self.mode = rule.get('mode', 'all')
        self.wake_senders = rule.get('wake_senders', [])
        self.exclude_senders = rule.get('exclude_senders', [])
        self.lists = {}
        for key in RULE_LISTS:
            compiled = []
            for term in rule.get(key, ()):
                field, pattern, regex = split_term(term)
                compiled.append((term, field, re.compile(pattern, re.I) if regex else normalize(pattern)))
            self.lists[key] = compiled

    def hit(self, key, fields):
        for term, field, pattern in self.lists[key]:
            haystack = fields[field] if field else fields['all']
            if (pattern in haystack) if isinstance(pattern, str) else pattern.search(haystack):
                return term
        return None

    def decide(self, letter):
        """(wakes, reason) for a parsed letter."""
        if self.mode == 'all':
            return True, 'mode all'
        address = letter['from']['address']
        if pattern := sender_match(address, self.wake_senders):
            return True, f'sender: {pattern}'
        if pattern := sender_match(address, self.exclude_senders):
            return False, f'stop sender: {pattern}'
        sender = f"{letter['from']['name']} {address}"
        fields = {'subject': normalize(letter['subject']), 'from': normalize(sender),
                  'text': normalize(letter.get('_text', '')), 'file': normalize(' | '.join(letter['attachments']))}
        fields['all'] = ' \n '.join(fields[f] for f in FIELDS)
        if term := self.hit('include_strong', fields):
            return True, f'strong: {term}'
        if term := self.hit('exclude', fields):
            return False, f'stop: {term}'
        if term := self.hit('include', fields):
            return True, f'include: {term}'
        return False, 'no trigger'


def rule_for(rules, folder):
    if not rules:
        return Rule({})
    return Rule({**rules.get('default', {}), **rules.get('folders', {}).get(folder, {})})


# ---- letters ----

def message_ref(account, folder, validity, uid):
    """The id read_message / get_attachment of classic-mail-mcp accept."""
    ref = {'account': account, 'folder': folder, 'validity': str(validity), 'uid': int(uid)}
    return base64.urlsafe_b64encode(json.dumps(ref, separators=(',', ':')).encode()).decode().rstrip('=')


def _header(msg, name):
    try:
        return str(msg.get(name) or '')
    except Exception:  # noqa: BLE001 - broken encoded words must not stop a wait
        return str(msg.get_all(name, [''])[0] if hasattr(msg, 'get_all') else '')


def _html_to_text(value):
    value = re.sub(r'(?is)<(script|style).*?</\1>', ' ', value)
    value = re.sub(r'(?i)<br\s*/?>|</p>|</div>|</tr>', '\n', value)
    return html.unescape(re.sub(r'<[^>]+>', ' ', value))


def parse_letter(raw, extra_names=()):
    """Subject, sender, recipients, text and attachment names of a raw (possibly truncated) letter."""
    msg = email.message_from_bytes(raw, policy=policy.default)
    plain, rich, names = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        try:
            name = part.get_filename()
        except Exception:  # noqa: BLE001
            name = None
        disposition = (part.get_content_disposition() or '').lower()
        if name or disposition == 'attachment':
            names.append(name or '(no name)')
            continue
        if part.get_content_maintype() != 'text':
            continue
        try:
            content = part.get_content()
        except Exception:  # noqa: BLE001 - unknown charset or broken transfer encoding
            payload = part.get_payload(decode=True) or b''
            content = payload.decode('utf-8', errors='replace')
        (rich if part.get_content_subtype() == 'html' else plain).append(content)
    text = '\n'.join(plain)
    if not text.strip():
        text = _html_to_text('\n'.join(rich))
    text = re.sub(r'[ \t\r\f\v]+', ' ', text)
    text = re.sub(r'\n\s*\n+', '\n\n', text).strip()
    for name in extra_names:
        if name not in names:
            names.append(name)
    name, address = parseaddr(_header(msg, 'from'))

    def people(header):
        return [{'name': n, 'address': a} for n, a in getaddresses([_header(msg, header)]) if a]
    return {'from': {'name': name, 'address': address.lower()}, 'to': people('to'), 'cc': people('cc'),
            'subject': _header(msg, 'subject'), 'date': _header(msg, 'date'),
            'message_id': _header(msg, 'message-id'), 'in_reply_to': _header(msg, 'in-reply-to'),
            'attachments': names, '_text': text[:TEXT_LIMIT]}


def imap_utf7(name):
    """Folder name in IMAP modified UTF-7 (RFC 3501 5.1.3)."""
    out, buf = [], []

    def flush():
        if buf:
            data = base64.b64encode(''.join(buf).encode('utf-16-be')).decode().rstrip('=').replace('/', ',')
            out.append('&' + data + '-')
            buf.clear()
    for char in name:
        if 0x20 <= ord(char) <= 0x7e:
            flush()
            out.append('&-' if char == '&' else char)
        else:
            buf.append(char)
    flush()
    return ''.join(out)


def quoted(folder):
    return '"' + imap_utf7(folder).replace('\\', '\\\\').replace('"', '\\"') + '"'


def _flat(data):
    parts = []
    for item in data or ():
        if isinstance(item, tuple):
            parts.extend(x for x in item if isinstance(x, bytes))
        elif isinstance(item, bytes):
            parts.append(item)
    return b' '.join(parts).decode('utf-8', errors='replace')


def structure_names(text):
    """Attachment names from a BODYSTRUCTURE response (used when only part of a big letter is fetched)."""
    names = []
    for value in re.findall(r'"(?:FILENAME|NAME)\*?" "((?:[^"\\]|\\.)*)"', text, re.I):
        try:
            decoded = str(email.header.make_header(email.header.decode_header(value)))
        except Exception:  # noqa: BLE001
            decoded = value
        if decoded not in names:
            names.append(decoded)
    return names


class ImapMailbox:
    """One IMAP connection, used from worker threads under a lock. Read-only: EXAMINE and BODY.PEEK."""

    def __init__(self, account, connect=None):
        self.account = account
        self.lock = threading.Lock()
        self.conn = None
        self._connect = connect or (lambda: imaplib.IMAP4_SSL(account['imapHost'], account['imapPort'], timeout=60))

    def _ready(self):
        if self.conn is None:
            conn = self._connect()
            conn.login(self.account['username'], self.account['password'])
            self.conn = conn
        return self.conn

    def _drop(self):
        conn, self.conn = self.conn, None
        if conn is not None:
            try:
                conn.logout()
            except Exception:  # noqa: BLE001
                pass

    def _run(self, work):
        with self.lock:
            for attempt in (1, 2):
                try:
                    return work(self._ready())
                except (OSError, imaplib.IMAP4.abort, EOFError):
                    self._drop()
                    if attempt == 2:
                        raise
                except imaplib.IMAP4.error:
                    self._drop()
                    raise

    def status(self, folders):
        """{folder: (uidvalidity, uidnext)}"""
        def work(conn):
            out = {}
            for folder in folders:
                typ, data = conn.status(quoted(folder), '(UIDNEXT UIDVALIDITY)')
                text = _flat(data)
                if typ != 'OK':
                    raise imaplib.IMAP4.error(f'No folder {folder!r}')
                nxt, validity = re.search(r'UIDNEXT (\d+)', text), re.search(r'UIDVALIDITY (\d+)', text)
                out[folder] = (int(validity[1]) if validity else 0, int(nxt[1]) if nxt else 0)
            return out
        return self._run(work)

    def fetch(self, folder, after_uid, limit=FETCH_LIMIT):
        """(uidvalidity, [(uid, size, raw, extra_names)]) for letters with UID > after_uid, oldest first."""
        def work(conn):
            typ, _ = conn.select(quoted(folder), readonly=True)
            if typ != 'OK':
                raise imaplib.IMAP4.error(f'No folder {folder!r}')
            try:
                validity = int(_flat(conn.response('UIDVALIDITY')[1]).split()[0])
                typ, data = conn.uid('SEARCH', None, f'UID {after_uid + 1}:*')
                uids = sorted(u for u in (int(x) for x in _flat(data).split() if x.isdigit()) if u > after_uid)
                out = []
                for uid in uids[:limit]:
                    _, meta = conn.uid('FETCH', str(uid), '(RFC822.SIZE BODYSTRUCTURE)')
                    meta_text = _flat(meta)
                    size = int(m[1]) if (m := re.search(r'RFC822\.SIZE (\d+)', meta_text)) else 0
                    if size <= FULL_FETCH_BYTES:
                        _, body = conn.uid('FETCH', str(uid), '(BODY.PEEK[])')
                        raw, extra = b''.join(i[1] for i in body if isinstance(i, tuple)), []
                    else:
                        _, body = conn.uid('FETCH', str(uid),
                                           f'(BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.{PARTIAL_TEXT_BYTES}>)')
                        raw, extra = b''.join(i[1] for i in body if isinstance(i, tuple)), structure_names(meta_text)
                    out.append((uid, size, raw, extra))
                return validity, out
            finally:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
        return self._run(work)


# ---- polling ----

class Poller:
    """Shared STATUS cache: at most one STATUS per folder per POLL_SECONDS for all running waits."""

    def __init__(self, mailbox, clock=time.time):
        self.mailbox, self.clock = mailbox, clock
        self.lock = asyncio.Lock()
        self.cache, self.when = {}, {}
        self.active = {}

    def register(self, folders):
        for folder in folders:
            self.active[folder] = self.active.get(folder, 0) + 1

    def unregister(self, folders):
        for folder in folders:
            self.active[folder] -= 1
            if self.active[folder] <= 0:
                del self.active[folder]

    async def status_for(self, folders, force=False):
        async with self.lock:
            now = self.clock()
            if force or any(now - self.when.get(f, -1e18) >= POLL_SECONDS * 0.9 for f in folders):
                stale = [f for f in dict.fromkeys([*folders, *self.active])
                         if force or now - self.when.get(f, -1e18) >= POLL_SECONDS * 0.5]
                got = await asyncio.to_thread(self.mailbox.status, stale)
                for folder in stale:
                    self.when[folder], self.cache[folder] = now, got[folder]
        return {f: self.cache[f] for f in folders}


def public_letter(letter, reason=None):
    out = {k: v for k, v in letter.items() if not k.startswith('_')}
    out['snippet'] = letter.get('_text', '')[:SNIPPET]
    if reason:
        out['reason'] = reason
    return out


async def run_watch(ctx, spec, deadline, tick=None):
    """Poll until a letter passes the rules or the deadline. Returns status, woken letters, skipped
    letters and the cursor of every folder."""
    cursors = {f: dict(c) for f, c in spec['after'].items()}
    folders = list(cursors)
    rules = ctx.rules(spec)
    per_folder = {f: rule_for(rules, f) for f in folders}
    own = (ctx.account.get('email') or '').lower()
    woke, skipped, reset, error = [], [], [], None
    ctx.poller.register(folders)
    try:
        while True:
            try:
                stats = await ctx.poller.status_for(folders)
                for folder in folders:
                    validity, uidnext = stats[folder]
                    cursor = cursors[folder]
                    if str(validity) != str(cursor['validity']):
                        cursors[folder] = {'validity': str(validity), 'uid': max(0, uidnext - 1)}
                        reset.append(folder)
                        continue
                    if uidnext and uidnext - 1 <= cursor['uid']:
                        continue
                    got_validity, items = await asyncio.to_thread(ctx.mailbox.fetch, folder, cursor['uid'])
                    if str(got_validity) != str(cursor['validity']):
                        continue                   # renumbered between STATUS and SELECT: next pass resets
                    for uid, size, raw, extra in items:
                        cursor['uid'] = uid
                        letter = parse_letter(raw, extra)
                        if letter['from']['address'] == own and not spec.get('include_own'):
                            continue
                        letter.update(folder=folder, uid=uid, size=size, account=ctx.account['id'],
                                      id=message_ref(ctx.account['id'], folder, got_validity, uid))
                        wakes, reason = per_folder[folder].decide(letter)
                        if wakes:
                            woke.append(public_letter(letter, reason))
                        elif len(skipped) < SKIPPED_LIMIT:
                            skipped.append({'folder': folder, 'uid': uid, 'id': letter['id'],
                                            'from': letter['from']['address'], 'subject': letter['subject'][:120],
                                            'attachments': letter['attachments'][:10], 'reason': reason})
                    if len(items) < FETCH_LIMIT and uidnext:
                        cursor['uid'] = max(cursor['uid'], uidnext - 1)   # deleted letters: do not fetch again
                error = None
            except (OSError, EOFError, imaplib.IMAP4.error) as problem:
                error = f'{type(problem).__name__}: {problem}'[:300]
            if woke:
                return {'status': 'message', 'messages': woke, 'skipped': skipped, 'cursors': cursors,
                        'reset': reset}
            if ctx.clock() + TICK_SECONDS > deadline:
                out = {'status': 'timeout', 'messages': [], 'skipped': skipped, 'cursors': cursors, 'reset': reset}
                if error:
                    out['mail_error'] = error
                return out
            if tick:
                await tick()
            await ctx.sleep(TICK_SECONDS)
    finally:
        ctx.poller.unregister(folders)


def result_payload(spec, outcome):
    after = spec['after']
    cursors = outcome.get('cursors') or after
    status = outcome['status']
    payload = {'status': status, 'messages': outcome.get('messages', []), 'skipped': outcome.get('skipped', []),
               'after': {f: c['uid'] for f, c in after.items()},
               'cursors': {f: c['uid'] for f, c in cursors.items()}}
    for key in ('error', 'mail_error'):
        if key in outcome:
            payload[key] = outcome[key]
    if outcome.get('reset'):
        payload['reset'] = outcome['reset']
        payload['reset_note'] = ('The server renumbered these folders (new UIDVALIDITY); their cursors restart at '
                                 'the newest letter. Search them once if a letter may have been missed.')
    payload['next'] = {
        'message': 'Read what woke you with read_message(account, id) (attachments: get_attachment), act, then '
                   'reconnect: the subscription already moved its cursors.',
        'timeout': 'Nothing passed the rules. Reconnect at once.',
    }.get(status, 'Reconnect, or create a new subscription if this one is gone.')
    if payload['skipped']:
        payload['next'] += ' Check skipped: if something there mattered, extend the rules (set_mail_wait_rules).'
    return payload


# ---- waits and subscriptions ----

class WaitStore:
    """Waits {id: record}. Secrets only as SHA-256. Subscriptions are saved to `path`."""

    def __init__(self, base_url=None, clock=time.time, path=None):
        self.base_url, self.clock, self.path = base_url, clock, path
        self.waits, self.running = {}, {}
        if path and Path(path).exists():
            try:
                self.waits = {k: v for k, v in json.loads(Path(path).read_text()).items()
                              if v.get('kind') == 'subscription'}
            except (OSError, ValueError):
                self.waits = {}
            for wait in self.waits.values():
                wait['connected'] = False
            self.save()

    def save(self):
        if self.path:
            subs = {k: v for k, v in self.waits.items() if v['kind'] == 'subscription'}
            temporary = Path(self.path).with_suffix('.tmp')
            temporary.write_text(json.dumps(subs, ensure_ascii=False))
            temporary.replace(self.path)

    def _prune(self):
        now = self.clock()
        gone = [k for k, w in self.waits.items()
                if (w['kind'] == 'wait' and not w['claimed'] and now > w['created'] + CLAIM_SECONDS)
                or (w['deadline'] < now - 60 and k not in self.running)]
        for key in gone:
            del self.waits[key]
        if gone:
            self.save()

    def _new(self, kind, spec, deadline, replace_key=''):
        self._prune()
        if replace_key:
            for key in [k for k, w in self.waits.items() if w.get('replace_key') == replace_key]:
                self.cancel(key, 'replaced')
        if len(self.waits) >= MAX_ACTIVE:
            raise ValueError(f'Too many active waits (max {MAX_ACTIVE}); cancel some with cancel_mail_wait')
        wait_id, secret = secrets.token_hex(16), secrets.token_urlsafe(32)
        self.waits[wait_id] = {'kind': kind, 'spec': spec, 'created': self.clock(), 'deadline': deadline,
                               'claimed': False, 'connected': False, 'replace_key': replace_key,
                               'secret_sha256': hashlib.sha256(secret.encode()).hexdigest()}
        return wait_id, f'{self.base_url}/wait/{wait_id}/{secret}'

    def create(self, spec, minutes, replace_key=''):
        if not 1 <= minutes <= MAX_WAIT_MINUTES:
            raise ValueError(f'timeout_minutes must be between 1 and {MAX_WAIT_MINUTES}')
        deadline = self.clock() + minutes * 60
        wait_id, url = self._new('wait', spec, deadline, replace_key)
        self.save()
        return wait_id, url, deadline

    def subscribe(self, spec, hours, replace_key='', alert_after_minutes=0):
        if not 1 <= hours <= MAX_SUBSCRIPTION_HOURS:
            raise ValueError(f'ttl_hours must be between 1 and {MAX_SUBSCRIPTION_HOURS}')
        if alert_after_minutes and not 5 <= alert_after_minutes <= 1440:
            raise ValueError('alert_after_minutes must be 0 (off) or 5–1440')
        deadline = self.clock() + hours * 3600
        wait_id, url = self._new('subscription', spec, deadline, replace_key)
        self.waits[wait_id].update(alert_after_minutes=alert_after_minutes, seen=self.clock(), connected_until=0)
        self.save()
        return wait_id, url, deadline

    def claim(self, wait_id, secret):
        self._prune()
        wait = self.waits.get(wait_id)
        if not wait or not hmac.compare_digest(wait['secret_sha256'], hashlib.sha256(secret.encode()).hexdigest()):
            raise WaitRejected(404, 'Unknown, cancelled or expired wait; start a new one')
        if wait['deadline'] <= self.clock():
            raise WaitRejected(410, 'This wait has expired; start a new one')
        if wait['kind'] == 'wait':
            if wait['claimed']:
                raise WaitRejected(409, 'This wait URL was already used; start a new wait')
        elif wait_id in self.running:
            self.stop(wait_id, 'replaced')       # a new connection takes over the subscription
        wait['claimed'] = wait['connected'] = True
        if wait['kind'] == 'subscription':
            wait['seen'] = self.clock()
            self.save()
        return wait

    def connected_until(self, wait_id, deadline):
        wait = self.waits.get(wait_id)
        if wait and wait['kind'] == 'subscription':
            wait['connected_until'] = deadline
            self.save()

    def stop(self, wait_id, reason):
        task = self.running.pop(wait_id, None)
        if task:
            task.end_reason = reason
            task.cancel()

    def release(self, wait_id, cursors=None):
        wait = self.waits.get(wait_id)
        if not wait:
            return
        if wait['kind'] == 'wait':
            del self.waits[wait_id]
            return
        wait['connected'] = False
        wait['seen'] = self.clock()
        if cursors:
            wait['spec']['after'] = cursors
        self.save()

    def cancel(self, wait_id, reason='cancelled'):
        keys = list(self.waits) if wait_id == 'all' else [wait_id]
        found = [k for k in keys if k in self.waits]
        for key in found:
            self.stop(key, reason)
            del self.waits[key]
        if found:
            self.save()
        return found

    def listing(self):
        self._prune()
        now = self.clock()
        return [{'wait_id': k, 'kind': w['kind'], 'folders': list(w['spec']['after']),
                 'cursors': {f: c['uid'] for f, c in w['spec']['after'].items()},
                 'rules_id': w['spec'].get('rules_id') or None, 'replace_key': w.get('replace_key') or None,
                 'created_seconds_ago': int(now - w['created']), 'expires_in_seconds': int(w['deadline'] - now),
                 'client_connected': k in self.running, 'url_opened': w['claimed'],
                 **({'alert_after_minutes': w['alert_after_minutes'],
                     'last_seen_seconds_ago': int(now - w.get('seen', now))}
                    if w.get('alert_after_minutes') else {})} for k, w in self.waits.items()]


class Context:
    def __init__(self, mailbox, account, rules_dir=None, sleep=asyncio.sleep, clock=time.time):
        self.mailbox, self.account = mailbox, account
        self.rules_dir = Path(rules_dir) if rules_dir else None
        self.sleep, self.clock = sleep, clock
        self.poller = Poller(mailbox, clock)

    def rules_path(self, rules_id):
        if not RULES_ID.fullmatch(rules_id or ''):
            raise ValueError('rules_id: 1–40 letters, digits, - or _')
        if not self.rules_dir:
            raise ValueError('Saved rules are not available here')
        return self.rules_dir / f'{rules_id}.json'

    def load_rules(self, rules_id):
        path = self.rules_path(rules_id)
        if not path.exists():
            raise ValueError(f'No rules saved under {rules_id!r}; create them with set_mail_wait_rules')
        return json.loads(path.read_text())

    def save_rules(self, rules_id, rules):
        path = self.rules_path(rules_id)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(json.dumps(rules, ensure_ascii=False, indent=1))

    def rules(self, spec):
        """Rules at the start of every connection, so set_mail_wait_rules applies to the next one."""
        if spec.get('rules_id'):
            return self.load_rules(spec['rules_id'])
        return spec.get('rules')


def parse_after(text):
    """'INBOX:123,Sent:45' or a JSON object {folder: uid}."""
    text = (text or '').strip()
    if not text:
        return {}
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return {str(f): int(u) for f, u in value.items()}
    except ValueError:
        pass
    return {f: int(u) for f, u in (part.rsplit(':', 1) for part in text.split(',') if part)}


async def wait_disconnect(receive):
    while (await receive())['type'] != 'http.disconnect':
        pass


def create_wait_app(store, ctx):
    """ASGI handler for GET /wait/<id>/<secret>: a long poll. Headers go out at once, a space every
    KEEPALIVE_SECONDS keeps proxies from closing the idle connection, then one JSON object. When the
    client goes away the poll stops. Subscriptions take ?minutes=1–360 (default 50) and ?after=INBOX:uid."""
    async def app(scope, receive, send):
        async def start(status):
            await send({'type': 'http.response.start', 'status': status,
                        'headers': [(b'content-type', b'application/json; charset=utf-8'),
                                    (b'cache-control', b'no-store'), (b'x-content-type-options', b'nosniff')]})

        async def finish(payload):
            await send({'type': 'http.response.body', 'body': json.dumps(payload, ensure_ascii=False).encode() + b'\n'})

        match = WAIT_PATH.search(scope.get('path', ''))
        if not match or not scope.get('path', '').endswith(match[0]):
            await start(404)
            return await finish({'status': 'error', 'error': 'Not found'})
        if scope.get('method') not in ('GET', 'POST'):
            await start(405)
            return await finish({'status': 'error', 'error': 'Use GET (curl URL)'})
        wait_id = match[1]
        try:
            query = parse_qs((scope.get('query_string') or b'').decode())
            minutes = int(query.get('minutes', ['50'])[0])
            after = parse_after(query.get('after', [''])[0])
            if not 1 <= minutes <= MAX_WAIT_MINUTES:
                raise ValueError
            wait = store.claim(wait_id, match[2])
        except WaitRejected as error:
            await start(error.status)
            return await finish({'status': 'error', 'error': str(error)})
        except ValueError:
            await start(400)
            return await finish({'status': 'error', 'error': 'Bad minutes or after'})
        spec = wait['spec']
        if wait['kind'] == 'subscription':
            cursors = {f: dict(c) for f, c in spec['after'].items()}
            for folder, uid in after.items():
                if folder in cursors:
                    cursors[folder]['uid'] = uid
            spec = {**spec, 'after': cursors}
            deadline = min(wait['deadline'], ctx.clock() + minutes * 60)
            store.connected_until(wait_id, deadline)
        else:
            deadline = wait['deadline']
        await start(200)
        last = [ctx.clock()]

        async def tick():
            if ctx.clock() - last[0] >= KEEPALIVE_SECONDS:
                last[0] = ctx.clock()
                await send({'type': 'http.response.body', 'body': b' ', 'more_body': True})

        task = asyncio.ensure_future(run_watch(ctx, spec, deadline, tick))
        task.end_reason = None
        store.running[wait_id] = task
        gone = asyncio.ensure_future(wait_disconnect(receive))
        cursors = None
        try:
            await asyncio.wait({task, gone}, return_when=asyncio.FIRST_COMPLETED)
            if not task.done():                  # client disconnected: nothing to send
                task.cancel()
                return
            try:
                outcome = task.result()
                cursors = outcome['cursors']
            except asyncio.CancelledError:
                outcome = {'status': task.end_reason or 'cancelled'}
            except Exception as error:  # noqa: BLE001 - report instead of dropping the connection
                outcome = {'status': 'error', 'error': str(error)[:300]}
            try:
                await finish(result_payload(spec, outcome))
            except Exception:  # noqa: BLE001 - the client went away; do not move the cursors
                cursors = None
        finally:
            gone.cancel()
            if store.running.get(wait_id) is task:
                del store.running[wait_id]
            if wait_id in store.waits and store.waits[wait_id] is wait:
                store.release(wait_id, cursors)
    return app


# ---- MCP tools (served by the gateway itself) ----

def _schema(properties, required=()):
    return {'type': 'object', 'properties': properties, 'required': list(required), 'additionalProperties': False}


FOLDERS = {'type': 'array', 'items': {'type': 'string'}, 'maxItems': MAX_FOLDERS,
           'description': 'IMAP folder paths as list_folders shows them. Default ["INBOX"].'}
AFTER = {'type': 'object', 'additionalProperties': {'type': 'integer'},
         'description': 'Start cursors {"INBOX": uid}: letters with a higher UID count. Default: the newest letter now.'}
RULES = {'type': 'object', 'description': 'Server-side filter, see get_mail_wait_rules for the format.'}
RULES_ID_ARG = {'type': 'string', 'description': 'Rules saved with set_mail_wait_rules (re-read at every connection).'}
REPLACE = {'type': 'string', 'description': 'A new wait with the same key cancels the old one.'}
INCLUDE_OWN = {'type': 'boolean', 'description': 'Also wake on letters sent from this mailbox. Default false.'}
READ = {'readOnlyHint': True, 'destructiveHint': False, 'openWorldHint': False}
WRITE = {'readOnlyHint': False, 'destructiveHint': False, 'openWorldHint': False}

TOOLS = [
    {'name': 'begin_mail_subscription', 'annotations': READ, 'description': (
        'Wait for new letters WITHOUT searching the mailbox on a timer. Returns a reusable URL for a watcher '
        'script on your computer: every connection (connect_command: curl URL?minutes=50, 1–360) is one long '
        'poll that returns within ~30 s of a new letter that passes the rules, or at the end of `minutes`. '
        'The server keeps per-folder UID cursors and moves them after every delivered answer; ?after=INBOX:uid '
        're-reads from an older point. A new connection replaces a running one. Rules (rules or rules_id) filter '
        'on subject, sender address/domain, text and attachment names; letters that do not pass come back in '
        '`skipped` with the reason. Each woken letter has `id` for read_message / get_attachment. Nothing is '
        'marked as read. Survives restarts; lives ttl_hours (1–168, default 168), cancel with cancel_mail_wait. '
        'alert_after_minutes (0 = off, 5–1440): if no client is connected for that long, a watchdog on the server '
        'alerts the owner in Telegram, so a dead watcher computer is noticed; replace_key names it in the alert. '
        'Keep the URL private: anyone who has it can read new letters of these folders until it expires.'),
     'inputSchema': _schema({'folders': FOLDERS, 'rules_id': RULES_ID_ARG, 'rules': RULES,
                             'ttl_hours': {'type': 'integer', 'minimum': 1, 'maximum': MAX_SUBSCRIPTION_HOURS},
                             'after': AFTER, 'include_own': INCLUDE_OWN, 'replace_key': REPLACE,
                             'alert_after_minutes': {'type': 'integer', 'minimum': 0, 'maximum': 1440}})},
    {'name': 'begin_mail_wait', 'annotations': READ, 'description': (
        'One-shot form of begin_mail_subscription: returns wait_command (curl) that finishes when a new letter '
        'passes the rules or after timeout_minutes (1–360, default 90). If finishing background commands wakes '
        'you (Claude Code), run it in the background and end your turn; otherwise run it in the foreground. '
        'The URL works once; a URL never opened is dropped after 15 min. For a permanent watcher use '
        'begin_mail_subscription.'),
     'inputSchema': _schema({'folders': FOLDERS, 'rules_id': RULES_ID_ARG, 'rules': RULES, 'after': AFTER,
                             'timeout_minutes': {'type': 'integer', 'minimum': 1, 'maximum': MAX_WAIT_MINUTES},
                             'include_own': INCLUDE_OWN, 'replace_key': REPLACE})},
    {'name': 'list_mail_waits', 'annotations': READ, 'description': (
        'Open mail waits and subscriptions of this connection: id, kind, folders, cursors, rules_id, age, expiry, '
        'whether a client is connected now.'),
     'inputSchema': _schema({})},
    {'name': 'cancel_mail_wait', 'annotations': WRITE, 'description': (
        'Cancel one mail wait or subscription by id, or every one with wait_id="all". A connected client gets '
        'status "cancelled". Never touches letters.'),
     'inputSchema': _schema({'wait_id': {'type': 'string'}}, ['wait_id'])},
    {'name': 'get_mail_wait_rules', 'annotations': READ, 'description': (
        'Saved mail wait rules: without rules_id the list of saved ids, with it the rules; plus the format.'),
     'inputSchema': _schema({'rules_id': {'type': 'string'}})},
    {'name': 'set_mail_wait_rules', 'annotations': WRITE, 'description': (
        'Save (replace) mail wait rules under rules_id for begin_mail_subscription / begin_mail_wait. Running '
        'subscriptions use them from their next connection. Only changes the server-side filter. ' + RULES_FORMAT),
     'inputSchema': _schema({'rules_id': {'type': 'string'}, 'rules': RULES}, ['rules_id', 'rules'])},
]
TOOL_NAMES = {t['name'] for t in TOOLS}


class MailWaits:
    """Subscriptions for one gateway owner: store, poller, tools and the /wait route."""

    def __init__(self, private, public, account, mailbox=None, sleep=asyncio.sleep, clock=time.time):
        self.account = account
        self.store = WaitStore(public, clock, Path(private) / 'mail-subscriptions.json')
        self.ctx = Context(mailbox or ImapMailbox(account), account, Path(private) / 'mail-wait-rules', sleep, clock)
        self.app = create_wait_app(self.store, self.ctx)

    async def make_spec(self, args):
        folders = list(dict.fromkeys(args.get('folders') or ['INBOX']))
        if not folders or len(folders) > MAX_FOLDERS or not all(isinstance(f, str) and f.strip() for f in folders):
            raise ValueError(f'folders: 1–{MAX_FOLDERS} folder names')
        rules, rules_id = args.get('rules'), args.get('rules_id') or ''
        if rules is not None and rules_id:
            raise ValueError('Pass rules or rules_id, not both')
        rules = validate_rules(rules)
        if rules_id:
            self.ctx.load_rules(rules_id)            # fail now if missing
        given = parse_after(json.dumps(args.get('after') or {}))
        stats = await self.ctx.poller.status_for(folders, force=True)
        after = {}
        for folder in folders:
            validity, uidnext = stats[folder]
            start = given.get(folder, 0)
            after[folder] = {'validity': str(validity), 'uid': start if start > 0 else max(0, uidnext - 1)}
        return {'after': after, 'rules': rules, 'rules_id': rules_id or None,
                'include_own': bool(args.get('include_own'))}

    async def call(self, name, args):
        args = args or {}
        if name == 'begin_mail_subscription':
            spec = await self.make_spec(args)
            wait_id, url, deadline = self.store.subscribe(spec, int(args.get('ttl_hours') or 168),
                                                          args.get('replace_key') or '',
                                                          int(args.get('alert_after_minutes') or 0))
            return {'subscription_id': wait_id, 'account': self.account['id'],
                    'cursors': {f: c['uid'] for f, c in spec['after'].items()}, 'url': url,
                    'expires_in_seconds': int(deadline - self.ctx.clock()),
                    'connect_command': f"curl -sS --max-time 3100 '{url}?minutes=50'",
                    'how_to': ('Run connect_command in a loop from a watcher script: on status "message" wake the '
                               'agent with the JSON, on "timeout" reconnect at once, on a connection error retry '
                               'after a few seconds. A 404 means the subscription is gone: create a new one.')}
        if name == 'begin_mail_wait':
            spec = await self.make_spec(args)
            minutes = int(args.get('timeout_minutes') or 90)
            wait_id, url, deadline = self.store.create(spec, minutes, args.get('replace_key') or '')
            return {'wait_id': wait_id, 'account': self.account['id'],
                    'cursors': {f: c['uid'] for f, c in spec['after'].items()}, 'wait_url': url,
                    'expires_in_seconds': int(deadline - self.ctx.clock()),
                    'wait_command': f"curl -sS --max-time {minutes * 60 + 60} '{url}'"}
        if name == 'list_mail_waits':
            waits = self.store.listing()
            return {'waits': waits, 'count': len(waits), 'max_active': MAX_ACTIVE}
        if name == 'cancel_mail_wait':
            found = self.store.cancel(str(args.get('wait_id', '')).strip())
            return {'cancelled': found, 'remaining': len(self.store.waits)}
        if name == 'get_mail_wait_rules':
            rules_id = args.get('rules_id') or ''
            if not rules_id:
                folder = self.ctx.rules_dir
                ids = sorted(p.stem for p in folder.glob('*.json')) if folder and folder.exists() else []
                return {'rules_ids': ids, 'format': RULES_FORMAT}
            return {'rules_id': rules_id, 'rules': self.ctx.load_rules(rules_id), 'format': RULES_FORMAT}
        if name == 'set_mail_wait_rules':
            clean = validate_rules(args.get('rules'))
            self.ctx.save_rules(args.get('rules_id', ''), clean)
            return {'saved': True, 'rules_id': args['rules_id'], 'folders': sorted(clean['folders']),
                    'terms': {k: sum(len(r.get(k, [])) for r in [clean['default'], *clean['folders'].values()])
                              for k in (*RULE_LISTS, *RULE_SENDERS)}}
        raise ValueError(f'Unknown tool {name}')


def load_account(config_path, account_id=''):
    accounts = json.loads(Path(config_path).read_text())['accounts']
    for account in accounts:
        if not account_id or account['id'] == account_id:
            return account
    raise ValueError(f'No mail account {account_id!r}')
