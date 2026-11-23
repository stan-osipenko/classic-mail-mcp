import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FastMCP } from 'fastmcp';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { simpleParser } from 'mailparser';
import { accountSchema } from '../src/config.js';
import { MailService } from '../src/mail.js';
import { SqliteStore } from '../src/sqlite.js';
import { FirestoreLedger } from '../src/store.js';
import { registerTools } from '../src/tools.js';
import type { Session } from '../src/auth.js';

test('large attachment travels through MCP chunks and fake SMTP once with idempotent retry', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mail-staged-test-'));
  const db = new SqliteStore(join(dir, 'data.sqlite'));
  let sends = 0,
    raw: Buffer | undefined;
  const account = accountSchema.parse({
    id: 'test',
    email: 'sender@example.com',
    username: 'test',
    password: 'synthetic',
    imapHost: 'imap.example.com',
    smtpHost: 'smtp.example.com',
    appendSent: false,
  });
  const mail = new MailService(
    [account],
    undefined,
    new FirestoreLedger(db),
    'test-hmac-key',
    (() => ({
      async sendMail(input: any) {
        sends++;
        raw = input.raw;
        return { accepted: ['target@example.com'], rejected: [] };
      },
      close() {},
    })) as any,
  );
  const server = new FastMCP<Session>({
    name: 'staged-test',
    version: '1.0.0',
    authenticate: async () => ({ sub: 'owner', email: 'owner@example.com' }),
    logger: { debug() {}, info() {}, warn() {}, error() {}, log() {} },
  });
  registerTools(server, mail, db);
  const client = new Client({ name: 'synthetic', version: '1.0.0' });
  const call = async (name: string, args: any) => {
    const result: any = await client.callTool({ name, arguments: args });
    if (result.isError) throw Error(JSON.stringify(result));
    return JSON.parse(result.content[0].text);
  };
  try {
    await server.start({
      transportType: 'httpStream',
      httpStream: {
        host: '127.0.0.1',
        port: 18924,
        endpoint: '/mcp',
        stateless: true,
        enableJsonResponse: true,
        cors: false,
      },
    });
    await client.connect(new StreamableHTTPClientTransport(new URL('http://127.0.0.1:18924/mcp')));
    const bytes = Buffer.alloc(8_367_636, 123),
      digest = createHash('sha256').update(bytes).digest('hex');
    const upload = await call('begin_attachment_upload', {
      account: 'test',
      filename: 'synthetic.pdf',
      contentType: 'application/pdf',
      size: bytes.length,
      sha256: digest,
    });
    const args = {
      account: 'test',
      uploadId: upload.uploadId,
      part: 0,
      base64: bytes.subarray(0, upload.chunkBytes).toString('base64'),
    };
    assert.equal((await call('put_attachment_chunk', args)).replayed, false);
    assert.equal((await call('put_attachment_chunk', args)).replayed, true);
    assert.throws(() =>
      db.putUploadChunk('other', 'test', upload.uploadId, 0, bytes.subarray(0, upload.chunkBytes)),
    );
    assert.throws(() => db.readUpload('owner', 'test', upload.uploadId), /incomplete/);
    for (
      let offset = upload.chunkBytes, part = 1;
      offset < bytes.length;
      offset += upload.chunkBytes, part++
    ) {
      await call('put_attachment_chunk', {
        ...args,
        part,
        base64: bytes.subarray(offset, offset + upload.chunkBytes).toString('base64'),
      });
    }
    assert.deepEqual(
      await call('verify_attachment_upload', { account: 'test', uploadId: upload.uploadId }),
      { verified: true, bytes: bytes.length },
    );
    const message = { to: ['target@example.com'], subject: 'synthetic', text: 'test' },
      key = randomUUID();
    const sent = await call('send_staged_message', {
      account: 'test',
      message,
      uploadIds: [upload.uploadId],
      idempotencyKey: key,
    });
    assert.equal(sent.delivery, 'accepted_by_smtp_not_delivery_confirmation');
    const retry = await call('send_staged_message', {
      account: 'test',
      message,
      uploadIds: [upload.uploadId],
      idempotencyKey: key,
    });
    assert.equal(retry.replayed, true);
    assert.equal(sends, 1);
    const parsed = await simpleParser(raw!);
    assert.equal(createHash('sha256').update(parsed.attachments[0].content).digest('hex'), digest);
  } finally {
    await client.close();
    await server.stop();
    await db.terminate();
    rmSync(dir, { recursive: true, force: true });
  }
});
