import assert from 'node:assert/strict';
import { test, before, after } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';
import multer from 'multer';
import { MongoClient, ObjectId } from 'mongodb';
import { registerLeadRemap } from '../lib/lead-remap.js';

const uri = process.env.LEAD_POOLS_TEST_MONGO_URI;
const integration = (name, fn) => test(name, { skip: !uri }, fn);
let db, leads, client, appServer, base, dest;
const scope = { listName: 'callback', customId: 'Test' };
const admin = new ObjectId().toString();

before(async () => {
  if (!uri) return;
  assert.match(uri, /^mongodb:\/\/(127\.0\.0\.1|localhost):\d+\//);
  client = await MongoClient.connect(uri);
  db = client.db('remap_test_' + new ObjectId());
  leads = db.collection('leads');
  dest = await mkdtemp(join(tmpdir(), 'lead-remap-'));
  const app = express();
  const auth = (req, res, next) => {
    if (!req.headers.authorization) return res.sendStatus(401);
    req.user = { id: req.headers.authorization };
    next();
  };
  registerLeadRemap(app, auth, multer({ dest }), () => leads, 'test-only');
  appServer = app.listen(0, '127.0.0.1');
  await new Promise(resolve => appServer.once('listening', resolve));
  base = 'http://127.0.0.1:' + appServer.address().port + '/admin/leads/remap/';
});

after(async () => {
  if (appServer) await new Promise(resolve => appServer.close(resolve));
  if (db) await db.dropDatabase();
  if (client) await client.close();
  if (dest) await rm(dest, { recursive: true, force: true });
});

async function send(action, spec, { token, file, batch = scope, user = admin, status = 200 } = {}) {
  const form = new FormData();
  for (const [key, value] of Object.entries(batch)) form.append(key, value);
  if (file) form.append('file', new Blob([file]), 'input.csv');
  if (token) form.append('token', token);
  if (spec) form.append('specification', JSON.stringify(spec));
  const response = await fetch(base + action, { method: 'POST', headers: { Authorization: user }, body: form });
  const result = await response.json();
  assert.equal(response.status, status, JSON.stringify(result));
  return result;
}

integration('in-place swaps keep agent work, IDs, timestamps, literal dotted fields and other batches intact', async () => {
  const contact = {
    ...scope, Name: 'Ada', Phone: '555', Address: 'name', assignedTo: new ObjectId(),
    'Prev. Company': '$literal value', 'Prev. Status': 'Old', Extra: 'custom',
    DISPOSITION: 'Do Not Call', history: [{ disposition: 'Sale' }], language: 'Spanish',
    notes: 'Saved', Timestamp: '2026-11-01', callback: { date: '2027-01-01' }, callbackDate: '2027-01-01'
  };
  const rows = [contact, { ...contact, listName: 'Other' }, { ...contact, customId: 'Other' }];
  await leads.insertMany(rows);
  assert.equal((await fetch(base + 'options')).status, 401);
  assert.equal((await fetch(base + 'apply', { method: 'POST' })).status, 401);
  const batches = await (await fetch(base + 'options', { headers: { Authorization: admin } })).json();
  assert.deepEqual(batches.find(batch => batch.listName === scope.listName).ids, ['Other', 'Test']);
  const info = await send('inspect');
  assert.equal(info.total, 1);
  assert.equal(info.assigned, 1);
  assert(info.stored.includes('Extra') && !info.stored.includes('notes') && !info.stored.includes('assignedTo'));
  const spec = { mode: 'stored', mapping: [
    { field: 'Name', source: 'Address' }, { field: 'Address', source: 'Name' },
    { field: 'Prev. Status', source: 'Prev. Company' }, { field: 'Prev. Company', source: 'Extra' }
  ] };
  const result = await send('preview', spec);
  assert.equal(result.changed, 1);
  assert.equal(result.assignedChanges, 1);
  assert.deepEqual(await leads.findOne(scope), contact);
  const params = { token: result.token };
  await send('apply', spec, { ...params, status: 409, user: 'another-admin' });
  await send('apply', spec, { ...params, status: 409, batch: { ...scope, customId: 'Other' } });
  await leads.updateOne(scope, { $set: { notes: 'New agent note' } });
  assert.deepEqual(await send('apply', spec, params), { updated: 1, conflicts: 0 });
  await send('apply', spec, { ...params, status: 409 });
  assert.deepEqual(await leads.findOne(scope), {
    ...contact, Name: 'name', Address: 'Ada', 'Prev. Company': 'custom',
    'Prev. Status': '$literal value', notes: 'New agent note'
  });
  for (const row of rows.slice(1)) assert.deepEqual(await leads.findOne({ _id: row._id }), row);
});

integration('CSV recovery uses unique keys, handles duplicate headers and skips blanks and missing rows', async () => {
  await leads.deleteMany({});
  const rows = ['111', '222', '222', '', '333', '444', '555'].map((Phone, i) =>
    ({ ...scope, Name: String(i), Phone, Comments: 'Keep' }));
  await leads.insertMany(rows);
  const file = '\uFEFF"Mobile",Name,Details,Details\n222,2,x,Two\n111,0,x,"a\nb"\n222,1,x,One\n,3,x,No\n333,4,x,X\n333,4,x,Y\n555,6,x,\n';
  const spec = { mode: 'csv', keys: [{ field: 'Phone', index: 0 }], mapping: [{ field: 'Comments', index: 3 }] };
  const initial = await send('preview', spec, { file });
  assert.deepEqual(initial.skipped, { ambiguous: 3, blank: 1, unmatched: 1 });
  assert.equal(initial.blankCells, 1);
  assert.equal(initial.changed, 1);
  spec.keys.push({ field: 'Name', index: 1 });
  const preview = await send('preview', spec, { file });
  assert.equal(preview.changed, 3);
  const params = { file, token: preview.token };
  await send('apply', spec, { ...params, file: file.replace('Two', 'Changed'), status: 409 });
  assert.deepEqual(await send('apply', spec, params), { updated: 3, conflicts: 0 });
  const docs = await leads.find().sort({ Name: 1 }).toArray();
  assert.deepEqual(docs.map(x => x.Comments), ['a\nb', 'One', 'Two', 'Keep', 'Keep', 'Keep', 'Keep']);
  assert.deepEqual(docs.map(x => x.Phone), rows.map(x => x.Phone));
});

integration('remaps require exact scope, allowed fields and an unchanged preview', async () => {
  await leads.deleteMany({});
  await leads.insertOne({ ...scope, Name: 'Name', Phone: '123', Product: 'Item' });
  const rule = { field: 'Comments', source: 'Product' };
  const spec = { mode: 'stored', mapping: [rule] };
  await send('inspect', null, { batch: { listName: 'callback' }, status: 400 });
  for (const field of ['assignedTo', 'notes', 'history', 'callback', 'DISPOSITION', 'customId', '_id', '$set']) {
    await send('preview', { ...spec, mapping: [{ ...rule, field }] }, { status: 400 });
  }
  await send('preview', { ...spec, mapping: [rule, rule] }, { status: 400 });
  await send('apply', spec, { status: 409 });
  const { token } = await send('preview', spec);
  await send('apply', { ...spec, mapping: [{ ...rule, field: 'Address' }] }, { token, status: 409 });
  await leads.updateOne(scope, { $set: { Product: 'Updated' } });
  await send('apply', spec, { token, status: 409 });
  assert.equal((await leads.findOne(scope)).Comments, undefined);
});

integration('a contact edited during a bulk write is skipped without overwriting the new value', async t => {
  await leads.deleteMany({});
  await leads.insertMany([{ ...scope, Name: 'A', Extra: 'one' }, { ...scope, Name: 'B', Extra: 'two' }]);
  const spec = { mode: 'stored', mapping: [{ field: 'Comments', source: 'Extra' }] };
  const { token } = await send('preview', spec);
  const original = leads.bulkWrite.bind(leads);
  t.mock.method(leads, 'bulkWrite', async operations => {
    await leads.updateOne({ Name: 'A' }, { $set: { Comments: 'Concurrent edit' } });
    return original(operations);
  });
  assert.deepEqual(await send('apply', spec, { token }), { updated: 1, conflicts: 1 });
  assert.equal((await leads.findOne({ Name: 'A' })).Comments, 'Concurrent edit');
  assert.equal((await leads.findOne({ Name: 'B' })).Comments, 'two');
});
