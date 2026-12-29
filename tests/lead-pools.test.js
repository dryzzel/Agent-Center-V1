import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import bcrypt from 'bcryptjs';
import express from 'express';
import { MongoClient, ObjectId } from 'mongodb';
import { leadSelection, assignmentUpdate } from '../lib/lead-selection.js';
import { CALLBACK_LIST, duplicateCandidates, leadPoolFilter, leadUpdateWithHistory } from '../lib/lead-pools.js';

test('pool parameter defaults and validation', () => {
  assert.deepEqual(leadPoolFilter(), {});
  assert.deepEqual(leadPoolFilter('all'), {});
  for (const invalid of ['', 'unknown', ['regular'], { value: 'regular' }]) {
    assert.throws(() => leadPoolFilter(invalid), /Invalid pool/);
  }
});

// Run only against an explicitly supplied, disposable local MongoDB instance.
// No application .env is loaded and the production server is never started.
const uri = process.env.LEAD_POOLS_TEST_MONGO_URI;
let client, db, server, base;
const agentId = new ObjectId();
const integration = (name, fn) => test(name, { skip: !uri }, fn);

before(async () => {
  if (!uri) return;
  assert.match(uri, /^mongodb:\/\/(127\.0\.0\.1|localhost):\d+\//);
  client = await new MongoClient(uri).connect();
  db = client.db(`lead_pool_test_${new ObjectId()}`);
  await db.collection('users').insertOne({ _id: agentId, username: 'Test agent', role: 'agent', progress: { currentIndex: 2 } });
  const app = express();
  app.use(express.json());
  const auth = (req, res, next) => { req.user = { id: agentId.toString() }; next(); };
  const source = await readFile(new URL('../server.js', import.meta.url), 'utf8');
  // Register the real route bodies without executing startup, remote services,
  // credentials, migrations or unrelated application endpoints.
  for (const [method, route] of [
    ['get', '/admin/leads'], ['post', '/admin/assign'], ['get', '/admin/leads/assignments'],
    ['get', '/admin/filters/options'], ['post', '/admin/leads/deduplicate/preview'],
    ['post', '/admin/leads/deduplicate'],
    ['post', '/admin/leads/reassign'], ['post', '/admin/leads/reassign-filtered'], ['put', '/admin/leads/:id'],
    ['post', '/agent/progress'], ['get', '/agent/data']
  ]) {
    const start = source.indexOf(`app.${method}("${route}",`);
    assert.notEqual(start, -1, `Missing route ${route}`);
    const tail = source.slice(start);
    const next = tail.slice(1).search(/^app\.(get|post|put|delete|use)\(/m);
    const routeSource = next < 0 ? tail : tail.slice(0, next + 1);
    vm.runInNewContext(routeSource, {
      app, db, ObjectId, authAdmin: auth, authAgent: auth,
      bcrypt, CALLBACK_LIST, duplicateCandidates, leadSelection, assignmentUpdate, leadUpdateWithHistory,
      console: { log() {}, error: console.error }
    });
  }
  server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) await new Promise(resolve => server.close(resolve));
  if (db) await db.dropDatabase();
  if (client) await client.close();
});

async function request(route, body, method = 'POST') {
  const response = await fetch(base + route, body === undefined ? {} : {
    method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
  });
  assert.equal(response.status, 200, await response.clone().text());
  return response.json();
}

integration('callback leads are independent of phone duplicate preview and deletion', async () => {
  const leads = db.collection('leads');
  await leads.deleteMany({});
  assert.deepEqual((await request('/admin/filters/options')).listNames, ['callback']);
  const password = 'fixture';
  await db.collection('users').updateOne({ _id: agentId }, { $set: { password: await bcrypt.hash(password, 4) } });
  await leads.insertMany([
    { Phone: '111', listName: 'callback', Name: 'Older callback', Timestamp: '2026-01-01' },
    { Phone: '111', listName: 'callback', Name: 'Newest callback', Timestamp: '2026-01-04' },
    { Phone: '111', listName: 'Prestige', Name: 'Keep', Timestamp: '2026-01-03' },
    { Phone: '111', listName: 'Orphan', Name: 'Remove', Timestamp: '2026-01-02', DISPOSITION: 'Callback' },
    { Phone: '222', listName: 'callback', Name: 'First' },
    { Phone: '222', listName: 'callback', Name: 'Second' },
    { Phone: '333', listName: 'callback', Name: 'Shared' },
    { Phone: '333', listName: 'Prestige', Name: 'Only regular lead' }
  ]);
  assert.deepEqual((await request('/admin/filters/options')).listNames, ['Orphan', 'Prestige', 'callback']);
  const route = '/admin/leads/deduplicate';
  const { count, preview } = await request(route + '/preview', {});
  assert.equal(count, 1);
  assert.equal(preview[0].kept.Name, 'Keep');
  assert.deepEqual(preview[0].removed.map(lead => lead.Name), ['Remove']);
  assert.equal((await request(route, { password })).count, 1);
  assert.equal((await request('/admin/leads?listName=callback')).total, 5);
  assert.equal(await leads.countDocuments({ Name: 'Remove' }), 0);
  assert.equal(await leads.countDocuments(), 7);
  assert.equal((await request(route + '/preview', {})).count, 0);
});

integration('filtered assignment starts at the first match across pages and respects the pool and sort order', async () => {
  const leads = db.collection('leads');
  await leads.deleteMany({});
  const template = {
    Name: 'Batch', Phone: '555', listName: 'callback', customId: 'A', assignedTo: null,
    Timestamp: '2026-12-01T00:00:00.000Z', DISPOSITION: 'Callback', history: [{ disposition: 'NA' }],
    language: 'English', 'Prev. Company': 'Example', Product: 'Roof', notes: 'note', Comments: 'preserve'
  };
  const rows = Array.from({ length: 1003 }, (_, i) => ({ ...template, Name: 'Batch ' + i }));
  await leads.insertMany([...rows, ...[
    { history: [{ disposition: 'Sale' }] }, { customId: 'B' }, { listName: 'Other' },
    { assignedTo: new ObjectId() }, { Name: 'Outside' }, { language: 'Other' }, { Product: 'Other' },
    { Timestamp: '2026-12-02T00:00:00.000Z' }, { DISPOSITION: 'Other' }, { 'Prev. Company': 'Other' }
  ].map(fields => ({ ...template, ...fields }))]);
  const filters = '?pool=regular&listName=callback&customId=A&assignedTo=unassigned&search=Batch&language=English&product=Roof&prevCompany=Example&endDate=2026-12-01&disposition=NA&disposition=Callback&sortBy=date&sortOrder=asc';
  const page = await request('/admin/leads' + filters + '&limit=50&page=2');
  assert.equal(page.total, 1003);
  assert.equal(page.leads[0]._id, rows[50]._id.toString());
  const url = '/admin/leads/reassign-filtered' + filters;
  const body = { newUserId: agentId.toString(), quantity: 1000, expectedTotal: page.total };
  assert.deepEqual(await request(url, body), { success: true, updated: 1000, skipped: 0 });
  const assigned = await leads.find({ assignedTo: agentId }).sort({ _id: 1 }).toArray();
  assert.deepEqual(assigned.map(row => row.Name), rows.slice(0, 1000).map(row => row.Name));
  assert(assigned.every(row => row.DISPOSITION === null && row.notes === null &&
    row.language === null && row.Comments === 'preserve' && row.history[0].disposition === 'NA'));
  assert.equal((await request(url, { ...body, quantity: 3, expectedTotal: 3 })).updated, 3);
  assert.equal(await leads.countDocuments({ assignedTo: agentId }), 1003);
  assert.equal((await request('/admin/leads?pool=excluded&search=Batch')).total, 1);
});

integration('filtered assignment rejects stale counts, invalid destinations and unsafe selection sizes', async () => {
  const leads = db.collection('leads');
  await leads.deleteMany({});
  await leads.insertMany([{ Name: 'Old', Timestamp: '2026-01-01' }, { Name: 'New', Timestamp: '2026-12-01' }]);
  const url = '/admin/leads/reassign-filtered?pool=regular&sortBy=date&sortOrder=desc';
  const body = { newUserId: agentId.toString(), quantity: 1, expectedTotal: 2 };
  for (const [route, fields, status] of [
    [url, { expectedTotal: 3 }, 409], [url, { newUserId: new ObjectId().toString() }, 400],
    [url, { quantity: 0 }, 400], [url, { quantity: 1.5 }, 400], [url, { quantity: 3 }, 400],
    [url.split('?')[0], {}, 400], [url + '&listName[$ne]=A', {}, 400]
  ]) {
    const response = await fetch(base + route, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...body, ...fields }) });
    assert.equal(response.status, status);
  }
  assert.equal(await leads.countDocuments({ assignedTo: agentId }), 0);
  await request(url, body);
  assert.equal((await leads.findOne({ assignedTo: agentId })).Name, 'New');
  await request(url + '&assignedTo=' + agentId, { ...body, expectedTotal: 1, newUserId: 'unassigned' });
  assert.equal(await leads.countDocuments({ assignedTo: agentId }), 0);
});

integration('current, historical and legacy dispositions partition leads; filters and pagination compose', async () => {
  const leads = db.collection('leads');
  await leads.deleteMany({});
  const dispositions = ['Sale', 'Do Not Call', 'Disconnected', 'DNC', 'DC'];
  const fixtures = dispositions.flatMap((disposition, i) => [
    { Name: `Current ${disposition}`, DISPOSITION: disposition, Timestamp: `2026-11-${10 + i}T00:00:00.000Z` },
    { Name: `Historic ${disposition}`, DISPOSITION: 'Callback', history: [{ disposition }], Timestamp: `2026-11-${20 + i}T00:00:00.000Z` }
  ]);
  fixtures.push({ Name: 'No history' }, { Name: 'Empty history', history: [] },
    { Name: 'Null history', DISPOSITION: null, history: null },
    { Name: 'Regular', DISPOSITION: 'Callback', history: [{ disposition: 'No Answer' }] });
  await leads.insertMany(fixtures.map(row => ({ ...row, assignedTo: agentId, listName: 'Fixture', language: 'English' })));
  assert.equal((await request('/admin/leads')).total, 14);
  assert.equal((await request('/admin/leads?pool=all')).total, 14);
  const regular = await request('/admin/leads?pool=regular');
  const excluded = await request('/admin/leads?pool=excluded');
  assert.equal(regular.total, 4);
  assert.equal(excluded.total, 10);
  assert.equal(new Set([...regular.leads, ...excluded.leads].map(row => row._id)).size, 14);
  const filtered = await request(`/admin/leads?pool=excluded&search=Historic&disposition=Callback&assignedTo=${agentId}&listName=Fixture&language=English&startDate=2026-11-20&endDate=2026-11-24&limit=2&page=2&sortBy=date&sortOrder=asc`);
  assert.equal(filtered.total, 5);
  assert.equal(filtered.totalPages, 3);
  assert.equal(filtered.page, 2);
  assert.deepEqual(filtered.leads.map(row => row.Name), ['Historic Disconnected', 'Historic DNC']);
  assert.equal((await request('/admin/leads?pool=regular&disposition=Sale')).total, 0);
  assert.equal((await fetch(base + '/admin/leads?pool=invalid')).status, 400);
  assert.equal((await fetch(base + '/admin/leads?pool=regular&pool=excluded')).status, 400);
});

integration('admin edits, assignment, reassignment and agent progress preserve excluded membership', async () => {
  const leads = db.collection('leads');
  await leads.deleteMany({});
  for (const disposition of ['Sale', 'Do Not Call', 'Disconnected', 'DNC', 'DC']) {
    for (const operation of ['edit', 'assign', 'reassign', 'progress']) {
      const { insertedId } = await leads.insertOne({ DISPOSITION: disposition, assignedTo: agentId, Timestamp: '2026-11-01T00:00:00.000Z' });
      const id = insertedId.toString();
      if (operation === 'edit') {
        await request(`/admin/leads/${id}`, { DISPOSITION: 'Callback', Name: '$literal name', history: [] }, 'PUT');
      } else if (operation === 'assign') {
        await request('/admin/assign', { userId: agentId.toString(), leadsToAssign: [id] });
      } else if (operation === 'reassign') {
        await request('/admin/leads/reassign', { newUserId: 'unassigned', leadIds: [id] });
      } else {
        await request('/agent/progress', { currentIndex: 3, originalIndex: id, updatedRow: { DISPOSITION: 'Callback', notes: '$literal note' } });
      }
      let row = await leads.findOne({ _id: insertedId });
      assert.ok(row.history.some(entry => entry.disposition === disposition));
      assert.equal(row.history[0].timestamp, '2026-11-01T00:00:00.000Z');
      assert.equal(row.DISPOSITION, ['assign', 'reassign'].includes(operation) ? null : 'Callback');
      if (operation === 'edit') assert.equal(row.Name, '$literal name');
      if (operation === 'progress') assert.equal(row.notes, '$literal note');
      const count = row.history.length;
      await request(`/admin/leads/${id}`, { DISPOSITION: '', history: [] }, 'PUT');
      row = await leads.findOne({ _id: insertedId });
      assert.equal(row.history.length, count);
      assert.equal(await leads.countDocuments({ _id: insertedId, ...leadPoolFilter('excluded') }), 1);
    }
  }
  // Ordinary leads with absent fields remain regular through an edit/reset.
  const { insertedId } = await leads.insertOne({ Name: 'New' });
  await request(`/admin/leads/${insertedId}`, { Name: 'Edited' }, 'PUT');
  assert.equal(await leads.countDocuments({ _id: insertedId, ...leadPoolFilter('regular') }), 1);
  await request(`/admin/leads/${insertedId}`, { DISPOSITION: 'Sale' }, 'PUT');
  await request(`/admin/leads/${insertedId}`, { DISPOSITION: 'Callback' }, 'PUT');
  assert.equal(await leads.countDocuments({ _id: insertedId, ...leadPoolFilter('excluded') }), 1);
});

integration('history is not duplicated; pool reads leave agent data, order and progress unchanged', async () => {
  const leads = db.collection('leads');
  await leads.deleteMany({});
  await leads.insertMany([
    { Name: 'First', assignedTo: agentId, DISPOSITION: 'Sale', history: [{ disposition: 'Sale' }] },
    { Name: 'Second', assignedTo: agentId, DISPOSITION: null },
    { Name: 'Third', assignedTo: agentId, DISPOSITION: 'Callback', history: [{ disposition: 'DNC' }] }
  ]);
  const beforeData = await request('/agent/data');
  await request('/admin/leads?pool=regular');
  await request('/admin/leads?pool=excluded');
  assert.deepEqual(await request('/agent/data'), beforeData);
  assert.equal(beforeData.data.length, 3);
  const first = await leads.findOne({ Name: 'First' });
  await request('/admin/leads/reassign', { newUserId: agentId.toString(), leadIds: [first._id.toString()] });
  assert.equal((await leads.findOne({ _id: first._id })).history.length, 1);
});

integration('assignment report counts all pools and batches per agent and list, including agents with zero leads', async () => {
  const leads = db.collection('leads');
  await leads.deleteMany({});
  const carlos = new ObjectId(), admin = new ObjectId(), empty = new ObjectId();
  await db.collection('users').insertMany([
    { _id: carlos, role: 'agent', username: 'Carlos', password: 'private' },
    { _id: admin, role: 'admin', username: 'Administrator' },
    { _id: empty, role: 'agent', username: 'No leads' }
  ]);
  await leads.insertMany([
    ...Array.from({ length: 1000 }, (_, i) => ({
      assignedTo: carlos, listName: i < 300 ? 'Prestige' : 'Clean Energy',
      customId: i < 150 ? 'First batch' : 'Second batch',
      DISPOSITION: i < 20 ? 'Do Not Call' : null,
      history: i === 500 ? [{ disposition: 'Sale' }] : []
    })),
    { assignedTo: agentId, listName: 'callback', Phone: '123' },
    { assignedTo: agentId, listName: 'callback', Phone: '123' },
    { assignedTo: agentId }, { assignedTo: agentId, listName: '  ' },
    { assignedTo: null }, { assignedTo: admin }, { assignedTo: new ObjectId() }
  ]);
  const url = '/admin/leads/assignments';
  const { agents } = await request(url);
  assert.deepEqual(agents, [
    { username: 'Carlos', total: 1000, lists: [
      { listName: 'Clean Energy', count: 700 }, { listName: 'Prestige', count: 300 }
    ] },
    { username: 'No leads', total: 0, lists: [] },
    { username: 'Test agent', total: 4, lists: [
      { listName: null, count: 2 }, { listName: 'callback', count: 2 }
    ] }
  ]);
  await leads.updateOne({ assignedTo: carlos }, { $set: { assignedTo: empty } });
  assert.deepEqual((await request(url)).agents.map(a => a.total), [999, 1, 4]);
});
