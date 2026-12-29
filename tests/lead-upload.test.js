import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';
import multer from 'multer';
import { ObjectId } from 'mongodb';
import { registerLeadUpload } from '../lib/lead-upload.js';

async function fixture(t) {
  const dest = await mkdtemp(join(tmpdir(), 'agent-upload-'));
  const inserted = [];
  const agent = { _id: new ObjectId(), username: 'Agent', role: 'agent' };
  const app = express();
  registerLeadUpload(app, (req, res, next) => next(), multer({ dest }),
    () => ({
      insertMany: async rows => inserted.push(...rows),
      findOne: async query => inserted.find(row => row.listName === query.listName && row.customId === query.customId)
    }), async id => agent._id.equals(id) ? agent : null);
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    await rm(dest, { recursive: true, force: true });
  });
  async function send(csv, mapping, preview = false, initialAgentId) {
    const body = new FormData();
    body.append('file', new Blob([csv]), 'contacts.csv');
    if (initialAgentId !== undefined) body.append('initialAgentId', initialAgentId);
    if (!preview || initialAgentId !== undefined) {
      body.append('listName', 'Prestige');
      body.append('customId', 'Batch 1');
      if (mapping) body.append('mapping', JSON.stringify(mapping));
    }
    const url = 'http://127.0.0.1:' + server.address().port + '/admin/upload';
    const response = await fetch(preview ? url + '/preview' : url, { method: 'POST', body });
    return { status: response.status, ...await response.json() };
  }
  return { inserted, send, agent };
}

test('direct upload assigns a verified agent on insert, preserves DNC and rejects repeated batches', async t => {
  const { inserted, send, agent } = await fixture(t);
  const csv = 'Phone,Initial DNC\n123,DNC\n123,';
  const { columns } = await send(csv, null, true);
  const id = agent._id.toString();
  assert.equal((await send(csv, columns, true, id)).initialAgent, 'Agent');
  assert.equal((await send(csv, columns, false, new ObjectId())).status, 400);
  agent.role = 'admin';
  assert.equal((await send(csv, columns, false, id)).status, 400);
  agent.role = 'agent';
  assert.equal(inserted.length, 0);
  assert.equal((await send(csv, columns, false, id)).status, 200);
  assert.equal((await send(csv, columns, false, id)).status, 409);
  assert.deepEqual(inserted.map(r => r.DISPOSITION), ['Do Not Call', null]);
  assert.ok(inserted.every(r => r.assignedTo === agent._id));
});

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

test('Initial DNC sets only marked dispositions, including on duplicate and blank phones', async t => {
  const { inserted, send } = await fixture(t);
  const csv = 'Phone,Prev. Status,Initial DNC\n123,Sale,\n123,, dnc \n,VM,Do Not Call\n456,DNC,';
  const preview = await send(csv, null, true);
  assert.equal(preview.dncCount, 2);
  assert.equal(preview.columns[2].locked, true);
  assert.equal(inserted.length, 0);
  assert.equal((await send(csv, preview.columns)).status, 200);
  assert.deepEqual(inserted.map(r => r.DISPOSITION), [null, 'Do Not Call', 'Do Not Call', null]);
  assert.ok(inserted.every(r => !('Initial DNC' in r) && r.assignedTo === null));
  assert.equal((await send('Phone,Initial DNC\n123,DNC')).status, 200);
  assert.equal(inserted.at(-1).DISPOSITION, 'Do Not Call');
});

test('invalid DNC values and bypassed or duplicate controls reject the whole file', async t => {
  const { inserted, send } = await fixture(t);
  const csv = 'Phone,Initial DNC\n123,DNC';
  const { columns } = await send(csv, null, true);
  for (const file of [csv + '\n456,Sale', csv + '\n456', 'Phone,Initial DNC,Initial DNC\n123,DNC,']) {
    assert.equal((await send(file, null, true)).status, 400);
    assert.equal((await send(file)).status, 400);
  }
  for (const target of ['Comments', 'skip', 'keep']) {
    columns[1].target = target;
    assert.equal((await send(csv, columns)).status, 400);
  }
  assert.equal(inserted.length, 0);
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
