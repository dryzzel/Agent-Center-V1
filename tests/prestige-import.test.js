import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { prestigeImport } from '../lib/prestige-import.js';

function fixture() {
  const groups = Array.from({ length: 6 }, (_, i) => ({
    _id: { list: 'Prestige List ' + (i + 1), agent: i === 5 ? 4 : i + 1 }, count: 10, imported: i === 0 ? 1 : 0
  }));
  const saved = [{ Phone: '+1 (305) 234-1000', 'Email or Second Phone': '305-234-1111', notes: 'keep' }];
  const leads = {
    aggregate: () => ({ toArray: async () => groups }),
    find: () => saved,
    createIndex: async (_, options) => assert.deepEqual(options, { unique: true, sparse: true }),
    insertMany: async rows => saved.push(...rows),
  };
  const users = { findOne: async ({ _id, role }) => role === 'agent' && { _id, username: 'Agent ' + _id } };
  const db = { collection: name => name === 'leads' ? leads : users };
  const batchId = randomUUID();
  const send = body => prestigeImport(db, { batchId, ...body });
  return { send, groups, saved };
}

function contact(i) {
  return {
    Name: 'Test', Phone: String(3052342000 + i), 'Email or Second Phone': '', Address: '',
    'Appointment date': '', Product: 'Win', 'Prev. Status': '', 'Call Log': '', 'Agent notes': '',
    'Verified full name': '', 'All known phone numbers': '', 'All known addresses': '',
    'Additional addresses': '', Zone: '', Age: '', 'Source reference': '', 'Lead source': '',
    'Lookup result': 'found', 'Original fields': '', 'Prestige row': String(i),
    'Original number as entered': '', dnc: i === 0, assignedTo: 'ignored', customId: 'ignored'
  };
}

test('read-only preview, current owners and fair distribution including a shared agent', async () => {
  const { send, saved } = fixture();
  const preview = await send({ action: 'preview', phones: ['3052341000', '3052341111', '3052342000'] });
  assert.deepEqual(preview.existing, ['3052341000', '3052341111']);
  assert.equal(saved.length, 1);
  const rows = Array.from({ length: 13 }, (_, i) => contact(i));
  const result = await send({ action: 'import', version: preview.version, rows });
  assert.deepEqual(result.lists.map(l => l.count), [3, 2, 2, 2, 2, 2]);
  assert.equal(saved[1].customId, 'Prestige List 2');
  assert.equal(saved[1].DISPOSITION, 'Do Not Call');
  assert.equal(saved[2].DISPOSITION, null);
  assert.equal(saved.filter(lead => lead.assignedTo === 4).length, 4);
  assert.equal(saved[0].notes, 'keep');
  await assert.rejects(send({ action: 'import', version: preview.version, rows }), /existing phone/);
  assert.equal(saved.length, 14);
});

test('duplicate numbers, changed assignments and ambiguous owners cannot be approved', async () => {
  const { send, groups, saved } = fixture();
  const { version } = await send({ action: 'preview', phones: [] });
  const commit = rows => send({ action: 'import', version, rows });
  await assert.rejects(commit([contact(1), contact(1)]), /Duplicate phone/);
  await assert.rejects(commit([{ ...contact(2), 'Email or Second Phone': '3052341111' }]), /existing phone/);
  groups[0]._id.agent = 4;
  await assert.rejects(commit([contact(1)]), /changed/);
  groups.push({ _id: { list: 'Prestige List 1', agent: 3 }, count: 10, imported: 0 });
  await assert.rejects(commit([contact(1)]), /majority/);
  assert.equal(saved.length, 1);
});

test('a split list follows its strict majority and discloses the split before approval', async () => {
  const { send, groups, saved } = fixture();
  groups[5].count = 2450;
  groups.push({ _id: { list: 'Prestige List 6', agent: 7 }, count: 1, imported: 0 });
  groups.push({ _id: { list: 'Prestige List 6', agent: null }, count: 3000, imported: 0 });
  const preview = await send({ action: 'preview', phones: [] });
  assert.deepEqual(preview.lists.find(l => l.name === 'Prestige List 6'), {
    name: 'Prestige List 6', agent: 'Agent 4', owned: 2450, assigned: 2451
  });
  await send({ action: 'import', version: preview.version, rows: Array.from({ length: 6 }, (_, i) => contact(i)) });
  assert.equal(saved.find(l => l.customId === 'Prestige List 6').assignedTo, 4);
});
