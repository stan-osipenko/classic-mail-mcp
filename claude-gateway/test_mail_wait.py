import asyncio
import base64
import json
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

import httpx
from starlette.testclient import TestClient

import gateway
import mail_wait

PUBLIC = 'https://mail.example.com'
ACCOUNT = {'id': 'alter', 'email': 'mail@example.com', 'username': 'u', 'password': 'p',
           'imapHost': 'imap.example.com', 'imapPort': 993}


def letter(sender, subject, text='', files=(), html=None):
    msg = EmailMessage()
    msg['From'], msg['To'], msg['Subject'] = sender, 'mail@example.com', subject
    msg.set_content(text or ' ')
    if html:
        msg.add_alternative(html, subtype='html')
    for name in files:
        msg.add_attachment(b'%PDF-1.4', maintype='application', subtype='pdf', filename=name)
    return msg.as_bytes()


class FakeMailbox:
    def __init__(self):
        self.folders = {'INBOX': {'validity': 7, 'letters': {}}}
        self.next_uid = {'INBOX': 11}
        self.status_calls = 0

    def add(self, raw, folder='INBOX'):
        uid = self.next_uid[folder]
        self.next_uid[folder] += 1
        self.folders[folder]['letters'][uid] = raw
        return uid

    def status(self, folders):
        self.status_calls += 1
        return {f: (self.folders[f]['validity'], self.next_uid[f]) for f in folders}

    def fetch(self, folder, after_uid, limit=mail_wait.FETCH_LIMIT):
        box = self.folders[folder]
        uids = sorted(u for u in box['letters'] if u > after_uid)[:limit]
        return box['validity'], [(u, len(box['letters'][u]), box['letters'][u], []) for u in uids]


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class RulesTests(unittest.TestCase):
    def decide(self, rule, raw):
        parsed = mail_wait.parse_letter(raw)
        return mail_wait.Rule(mail_wait.validate_rules({'default': rule})['default']).decide(parsed)

    def test_fields_senders_and_order(self):
        raw = letter('Иванов <ivanov@Supplier.example>', 'Акт КС-2 за декабрь', 'Добрый день, подписанный акт во вложении',
                     ['КС-2 №5.pdf'])
        self.assertEqual(self.decide({}, raw), (True, 'mode all'))
        self.assertEqual(self.decide({'mode': 'filter', 'wake_senders': ['@supplier.example']}, raw), (True, 'sender: @supplier.example'))
        self.assertEqual(self.decide({'mode': 'filter', 'wake_senders': ['supplier.example']}, raw)[0], True)
        self.assertEqual(self.decide({'mode': 'filter', 'exclude_senders': ['ivanov@supplier.example'],
                                      'include': ['акт']}, raw), (False, 'stop sender: ivanov@supplier.example'))
        self.assertEqual(self.decide({'mode': 'filter', 'include': ['subject:re:^акт']}, raw), (True, 'include: subject:re:^акт'))
        self.assertEqual(self.decide({'mode': 'filter', 'include': ['file:кс-2']}, raw), (True, 'include: file:кс-2'))
        self.assertEqual(self.decide({'mode': 'filter', 'include': ['subject:подписанный']}, raw), (False, 'no trigger'))
        self.assertEqual(self.decide({'mode': 'filter', 'include': ['text:подписанный']}, raw)[0], True)
        self.assertEqual(self.decide({'mode': 'filter', 'include': ['акт'], 'exclude': ['декабрь']}, raw),
                         (False, 'stop: декабрь'))
        self.assertEqual(self.decide({'mode': 'filter', 'include_strong': ['кс‑2'], 'exclude': ['декабрь']}, raw),
                         (True, 'strong: кс‑2'))
        self.assertFalse(self.decide({'mode': 'filter', 'wake_senders': ['plier.example']}, raw)[0])

    def test_validation(self):
        for bad in ({'default': {'mode': 'x'}}, {'default': {'include': ['re:(']}}, {'default': {'foo': 1}},
                    {'default': {'wake_senders': ['not an address']}}, {'chats': {}}):
            with self.assertRaises(ValueError, msg=bad):
                mail_wait.validate_rules(bad)

    def test_parse_html_and_ref(self):
        parsed = mail_wait.parse_letter(letter('a@b.example', 'Тема', html='<p>Привет&nbsp;<b>мир</b></p>'))
        self.assertIn('Привет', parsed['_text'])
        ref = json.loads(base64.urlsafe_b64decode(mail_wait.message_ref('alter', 'INBOX', 7, 12) + '=='))
        self.assertEqual(ref, {'account': 'alter', 'folder': 'INBOX', 'validity': '7', 'uid': 12})

    def test_utf7(self):
        self.assertEqual(mail_wait.imap_utf7('Отправленные'), '&BB4EQgQ,BEAEMAQyBDsENQQ9BD0ESwQ1-')
        self.assertEqual(mail_wait.imap_utf7('A&B'), 'A&-B')

    def test_structure_names(self):
        text = '("APPLICATION" "PDF" ("NAME" "=?utf-8?b?0JDQutGCLnBkZg==?=") NIL NIL "BASE64" 10 NIL ("ATTACHMENT" ("FILENAME" "big.zip")))'
        self.assertEqual(mail_wait.structure_names(text), ['Акт.pdf', 'big.zip'])


class WaitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.private = Path(temp.name)
        (self.private / 'backend-token').write_text('backend-secret\n')
        self.box, self.clock = FakeMailbox(), Clock()
        self.backend_calls = []

        async def sleep(seconds):
            self.clock.now += seconds
            await asyncio.sleep(0)
        self.sleep = sleep
        self.mail = mail_wait.MailWaits(self.private, PUBLIC, ACCOUNT, self.box, sleep, self.clock)
        self.app = self.make_app(self.mail)
        self.web = TestClient(self.app, base_url=PUBLIC)
        self.token = self.app.state.provider.mint('c', ['mail'], 'f').access_token

    def make_app(self, mail):
        def backend(request):
            self.backend_calls.append(json.loads(request.content))
            return httpx.Response(200, json={'jsonrpc': '2.0', 'id': 1, 'result': {'tools': [{'name': 'read_message'}]}})
        return gateway.create_app(self.private, PUBLIC, 'http://127.0.0.1:1/mcp', transport=httpx.MockTransport(backend),
                                  log=lambda line, flush: None, mail=mail)

    def rpc(self, method, params=None):
        return self.web.post('/mcp', headers={'Authorization': 'Bearer ' + self.token},
                             json={'jsonrpc': '2.0', 'id': 5, 'method': method, 'params': params or {}}).json()

    def tool(self, name, **args):
        answer = self.rpc('tools/call', {'name': name, 'arguments': args})
        return answer['result']

    def test_tools_listed_and_auth_required(self):
        names = [t['name'] for t in self.rpc('tools/list')['result']['tools']]
        self.assertEqual(names[0], 'read_message')
        self.assertIn('begin_mail_subscription', names)
        denied = self.web.post('/mcp', json={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                                             'params': {'name': 'list_mail_waits'}})
        self.assertEqual(denied.status_code, 401)

    def test_sse_tools_list(self):
        raw = b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"tools":[]}}\n\n'
        out = gateway.add_tools(raw, 'text/event-stream', mail_wait.TOOLS).decode()
        self.assertIn('begin_mail_wait', out)
        self.assertTrue(out.endswith('\n\n'))

    def test_subscription_filters_and_moves_cursors(self):
        self.box.add(letter('old@x.example', 'old'))
        self.assertTrue(self.tool('set_mail_wait_rules', rules_id='project', rules={
            'default': {'mode': 'filter', 'wake_senders': ['@supplier.example'], 'include': ['subject:акт']}})['structuredContent']['saved'])
        sub = self.tool('begin_mail_subscription', rules_id='project', replace_key='watcher',
                        alert_after_minutes=30)['structuredContent']
        self.assertEqual(sub['cursors'], {'INBOX': 11})
        saved = json.loads((self.private / 'mail-subscriptions.json').read_text())
        self.assertNotIn(sub['url'].rsplit('/', 1)[1], json.dumps(saved))
        self.box.add(letter('spam@shop.example', 'Скидки'))
        self.box.add(letter('mail@example.com', 'Акт от нас'))           # own letter: silent
        uid = self.box.add(letter('Петров <petrov@supplier.example>', 'Вопрос', 'текст', ['смета.xlsx']))
        answer = self.web.get(sub['url'] + '?minutes=5').json()
        self.assertEqual(answer['status'], 'message')
        self.assertEqual([m['uid'] for m in answer['messages']], [uid])
        self.assertEqual(answer['messages'][0]['attachments'], ['смета.xlsx'])
        self.assertEqual(answer['messages'][0]['reason'], 'sender: @supplier.example')
        self.assertEqual([s['reason'] for s in answer['skipped']], ['no trigger'])
        self.assertEqual(answer['cursors'], {'INBOX': uid})
        # next connection starts from the stored cursor: nothing new → timeout
        self.assertEqual(self.web.get(sub['url'] + '?minutes=1').json()['status'], 'timeout')
        # ?after re-reads
        again = self.web.get(sub['url'] + f'?minutes=1&after=INBOX:{uid - 1}').json()
        self.assertEqual([m['uid'] for m in again['messages']], [uid])
        listing = self.tool('list_mail_waits')['structuredContent']
        self.assertEqual(listing['waits'][0]['alert_after_minutes'], 30)
        # survives a restart
        restarted = mail_wait.MailWaits(self.private, PUBLIC, ACCOUNT, self.box, self.sleep, self.clock)
        self.assertEqual(restarted.store.waits[sub['subscription_id']]['spec']['after']['INBOX']['uid'], uid)
        self.assertEqual(self.tool('cancel_mail_wait', wait_id='all')['structuredContent']['cancelled'],
                         [sub['subscription_id']])
        self.assertEqual(self.web.get(sub['url']).status_code, 404)

    def test_one_shot_wait_and_bad_secret(self):
        wait = self.tool('begin_mail_wait', timeout_minutes=2)['structuredContent']
        self.assertEqual(self.web.get(wait['wait_url'][:-3] + 'abc').status_code, 404)
        self.box.add(letter('a@b.example', 'hi'))
        self.assertEqual(self.web.get(wait['wait_url']).json()['status'], 'message')
        self.assertEqual(self.web.get(wait['wait_url']).status_code, 404)    # used once, then gone

    def test_uidvalidity_reset(self):
        sub = self.tool('begin_mail_subscription')['structuredContent']
        self.box.folders['INBOX']['validity'] = 8
        self.box.add(letter('a@b.example', 'after renumbering'))
        answer = self.web.get(sub['url'] + '?minutes=1').json()
        self.assertEqual(answer['reset'], ['INBOX'])
        self.assertEqual(answer['status'], 'timeout')

    def test_errors_are_tool_errors(self):
        result = self.tool('begin_mail_subscription', rules={'default': {'mode': 'bad'}})
        self.assertTrue(result['isError'])
        self.assertTrue(self.tool('begin_mail_subscription', folders=['Nope'])['isError'])
        self.assertTrue(self.tool('get_mail_wait_rules', rules_id='missing')['isError'])
        self.assertEqual(self.backend_calls, [])

    def test_watchdog_fields(self):
        sub = self.tool('begin_mail_subscription', alert_after_minutes=10)['structuredContent']
        saved = json.loads((self.private / 'mail-subscriptions.json').read_text())[sub['subscription_id']]
        for key in ('deadline', 'connected', 'connected_until', 'seen', 'created', 'alert_after_minutes', 'replace_key'):
            self.assertIn(key, saved)


if __name__ == '__main__':
    unittest.main()
