import { createHash, timingSafeEqual } from 'node:crypto';
import express from 'express';

const lists = Array.from({ length: 6 }, (_, i) => 'Prestige List ' + (i + 1));
const fields = [
  'Name', 'Phone', 'Email or Second Phone', 'Address', 'Appointment date', 'Product',
  'Prev. Status', 'Call Log', 'Agent notes', 'Verified full name', 'All known phone numbers',
  'All known addresses', 'Additional addresses', 'Zone', 'Age', 'Source reference',
  'Lead source', 'Lookup result', 'Original fields', 'Prestige row', 'Original number as entered'
];
const phonePattern = /^[2-9]\d{2}[2-9]\d{6}$/;

function check(ok, message, status = 400) {
  if (!ok) throw Object.assign(new Error(message), { status });
}

// Never guess the agent from the list number or a historical upload receipt.
async function currentLists(db) {
  const groups = await db.collection('leads').aggregate([
    { $match: { listName: 'Prestige', customId: { $in: lists } } },
    { $group: {
      _id: { list: '$customId', agent: '$assignedTo' }, count: { $sum: 1 },
      imported: { $sum: { $cond: ['$whitepagesPhones', 1, 0] } }
    } }
  ]).toArray();
  const destinations = [];
  for (const name of lists) {
    // A single reassigned lead should not change the destination for the list.
    const entries = groups.filter(g => g._id.list === name);
    const owners = entries.filter(g => g._id.agent);
    const assigned = owners.reduce((sum, g) => sum + g.count, 0);
    const owner = owners.find(g => g.count > assigned / 2);
    check(owner, name + ' needs a majority owner before importing.', 409);
    const user = await db.collection('users').findOne(
      { _id: owner._id.agent, role: 'agent' }, { projection: { username: 1 } }
    );
    check(user?.username, name + ' has no active agent.', 409);
    const imported = entries.reduce((sum, g) => sum + g.imported, 0);
    destinations.push({ name, agent: user.username, id: user._id, imported, assigned, owned: owner.count });
  }
  // Rotate remainders toward lists that received fewer automatic imports.
  destinations.sort((a, b) => a.imported - b.imported);
  const version = createHash('sha256').update(JSON.stringify(destinations)).digest('hex');
  return { destinations, version };
}

function normalize(value) {
  const text = String(value ?? '').trim();
  if (text.includes('@')) return '';
  return text.replace(/(?:ext(?:ension)?|x)\.?\s*\d+$/i, '').replace(/\D/g, '').replace(/^1(?=\d{10}$)/, '');
}

// Legacy lists mix formatted, numeric and ten-digit phones. Read only the two
// contact fields, never return any unrelated contact data to Whitepages.
async function existingPhones(leads, phones) {
  const remaining = new Set(phones);
  if (!remaining.size) return [];
  const cursor = leads.find({}, { projection: { _id: 0, Phone: 1, 'Email or Second Phone': 1, whitepagesPhones: 1 } });
  for await (const lead of cursor) {
    remaining.delete(normalize(lead.Phone));
    remaining.delete(normalize(lead['Email or Second Phone']));
    if (Array.isArray(lead.whitepagesPhones)) lead.whitepagesPhones.forEach(phone => remaining.delete(phone));
    if (!remaining.size) break;
  }
  return phones.filter(phone => !remaining.has(phone));
}

function validate(row) {
  check(row && typeof row.dnc === 'boolean' && fields.every(key => typeof row[key] === 'string'),
    'Invalid Prestige contact fields.');
  check(phonePattern.test(row.Phone) && (!row['Email or Second Phone'] || phonePattern.test(row['Email or Second Phone'])),
    'Invalid Prestige phone.');
  return Object.fromEntries(fields.map(key => [key, row[key]]));
}

export async function prestigeImport(db, body) {
  const { action, batchId, rows, phones, version } = body || {};
  check(typeof batchId === 'string' && /^[a-f0-9-]{36}$/i.test(batchId), 'Invalid batch.');
  check(action === 'preview' || action === 'import', 'Invalid import action.');
  const leads = db.collection('leads');
  const roster = await currentLists(db);
  if (action === 'preview') {
    check(Array.isArray(phones) && phones.every(p => typeof p === 'string' && phonePattern.test(p)), 'Invalid phones.');
    return {
      version: roster.version,
      lists: roster.destinations.map(({ name, agent, owned, assigned }) => ({ name, agent, owned, assigned })),
      existing: await existingPhones(leads, phones)
    };
  }

  check(version === roster.version, 'List assignments or counts changed. Review again.', 409);
  check(Array.isArray(rows) && rows.length, 'No leads selected.');
  const contacts = rows.map(validate);
  const numbers = contacts.flatMap(c => [...new Set([c.Phone, c['Email or Second Phone']].filter(Boolean))]);
  check(new Set(numbers).size === numbers.length, 'Duplicate phone in selection.', 409);
  check(!(await existingPhones(leads, numbers)).length, 'An existing phone was found. Review again.', 409);

  // A unique multikey index protects both numbers during parallel imports.
  // Existing leads are never rewritten, assigned or reset by this endpoint.
  await leads.createIndex({ whitepagesPhones: 1 }, { unique: true, sparse: true });
  const counts = roster.destinations.map(({ name, agent }) => ({ name, agent, count: 0 }));
  const docs = contacts.map((contact, index) => {
    const pos = index % lists.length;
    const dest = roster.destinations[pos];
    counts[pos].count++;
    return {
      ...contact, listName: 'Prestige', customId: dest.name, assignedTo: dest.id,
      DISPOSITION: rows[index].dnc ? 'Do Not Call' : null, Timestamp: new Date().toISOString(),
      whitepagesPhones: [contact.Phone, contact['Email or Second Phone']].filter(Boolean), whitepagesBatch: batchId
    };
  });
  await leads.insertMany(docs, { ordered: true });
  return { inserted: docs.length, lists: counts };
}

// A dedicated credential grants only this import. No admin login or JWT reuse.
export function registerPrestigeImport(app, database) {
  app.post('/integrations/whitepages/prestige', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    const key = process.env.PRESTIGE_IMPORT_TOKEN;
    if (!key || key.length < 32) return res.sendStatus(404);
    const actual = Buffer.from(req.get('Authorization') || '');
    const expected = Buffer.from('Bearer ' + key);
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return res.sendStatus(401);
    next();
  }, express.json({ limit: '32mb' }), async (req, res) => {
    try {
      res.json(await prestigeImport(database(), req.body));
    } catch (err) {
      if ([400, 409].includes(err.status)) return res.status(err.status).json({ error: err.message });
      console.error('Prestige import failed', err.name, err.code);
      res.status(err.code === 11000 ? 409 : 500).json({
        error: 'Import interrupted. Refresh the preview to check which phones remain.'
      });
    }
  });
}
