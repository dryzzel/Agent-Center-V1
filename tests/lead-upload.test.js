import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';
import multer from 'multer';
import { registerLeadUpload } from '../lib/lead-upload.js';

async function fixture(t) {
  const dest = await mkdtemp(join(tmpdir(), 'agent-upload-'));
  const inserted = [];
  const app = express();
  registerLeadUpload(app, (req, res, next) => next(), multer({ dest }),
    () => ({ insertMany: async rows => inserted.push(...rows) }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    await rm(dest, { recursive: true, force: true });
  });
  async function send(csv, mapping, preview = false) {
    const body = new FormData();
    body.append('file', new Blob([csv]), 'contacts.csv');
    if (!preview) {
      body.append('listName', 'Prestige');
      body.append('customId', 'Batch 1');
      if (mapping) body.append('mapping', JSON.stringify(mapping));
    }
    const url = 'http://127.0.0.1:' + server.address().port + '/admin/upload';
    const response = await fetch(preview ? url + '/preview' : url, { method: 'POST', body });
    return { status: response.status, ...await response.json() };
  }
  return { inserted, send };
}

test('review and edit duplicate source columns by position before importing', async t => {
  const { inserted, send } = await fixture(t);
  const csv = '\uFEFF"Full Name",Mobile,Mobile,Source,history,Comments\r\n"Doe, Pat",555,00123,West,ignored,"a\nb"\r\n\r\nSam,456,00789,East,ignored,\r\n';
  const preview = await send(csv, null, true);
  assert.equal(preview.count, 2);
  assert.equal(preview.samples[0][0], 'Doe, Pat');
  assert.equal(preview.samples[0][5], 'a\nb');
  assert.deepEqual(preview.columns.map(c => c.target), ['Name', 'Phone', 'Phone', 'keep', 'skip', 'Comments']);
  assert.equal(inserted.length, 0);
  assert.equal((await send(csv, preview.columns)).status, 400);
  preview.columns[1].target = 'skip';
  preview.columns[5].target = 'Call Log';
  assert.equal((await send(csv, preview.columns)).status, 200);
  assert.equal(inserted.length, 2);
  const { Timestamp, ...lead } = inserted[0];
  assert.ok(Date.parse(Timestamp));
  assert.deepEqual(lead, { Name: 'Doe, Pat', Phone: '00123', Source: 'West', 'Call Log': 'a\nb',
    listName: 'Prestige', customId: 'Batch 1', assignedTo: null, DISPOSITION: null });
  assert.equal(inserted[1].Phone, '00789');
});

test('reject stale or unsafe mappings, missing Phone and malformed rows before inserting', async t => {
  const { inserted, send } = await fixture(t);
  const csv = 'Name,Phone,assignedTo\nSam,0123,test';
  const { columns } = await send(csv, null, true);
  for (const target of ['keep', 'history', 'assignedTo', '$set', '__proto__']) {
    assert.equal((await send(csv, [...columns.slice(0, 2), { header: 'assignedTo', target }])).status, 400);
  }
  assert.equal((await send(csv.replace('Name', 'Address'), columns)).status, 400);
  assert.equal((await send(csv + '\nBad,row', columns)).status, 400);
  assert.equal((await send('Name,Phone\n', null, true)).status, 400);
  columns[1].target = 'skip';
  assert.equal((await send(csv, columns)).status, 400);
  assert.equal(inserted.length, 0);
  assert.equal((await send('\uFEFFName,Phone,Extra\nLegacy,123,ok')).status, 200);
  assert.equal(inserted[0].Name, 'Legacy');
  assert.equal(inserted[0].Extra, 'ok');
});
