import { createHmac } from 'node:crypto';
import { unlink } from 'node:fs/promises';
import { column, fields, parseContacts } from './lead-upload.js';

function check(condition, message, status = 400) {
  if (!condition) throw Object.assign(new Error(message), { status });
}

const text = value => typeof value === 'string' || typeof value === 'number';
function sample(value) {
  const content = String(value ?? '');
  return content.length > 240 ? content.slice(0, 240) + '…' : content;
}

function storedColumns(leads) {
  const columns = new Set();
  for (const lead of leads) {
    for (const key of Object.keys(lead)) {
      if (!columns.has(key) && column(key).canKeep && text(lead[key])) columns.add(key);
    }
  }
  return [...columns];
}

// A key must identify exactly one contact on each side. Never match by row order.
function matchRows(leads, csv, keys) {
  function key(values) {
    if (!values.every(v => text(v) && String(v).trim())) return null;
    return JSON.stringify(values.map(v => String(v).trim()));
  }
  const leadKeys = leads.map(lead => key(keys.map(k => lead[k.field])));
  const counts = new Map();
  for (const id of leadKeys) counts.set(id, (counts.get(id) || 0) + 1);
  const index = new Map();
  for (const row of csv.rows) {
    const id = key(keys.map(k => row[k.index]));
    if (id) index.set(id, index.has(id) ? null : row);
  }
  const skipped = { blank: 0, ambiguous: 0, unmatched: 0 };
  const matches = leadKeys.map(id => {
    if (!id) skipped.blank++;
    else if (counts.get(id) > 1 || index.get(id) === null) skipped.ambiguous++;
    else if (!index.has(id)) skipped.unmatched++;
    else return index.get(id);
    return null;
  });
  return { matches, skipped };
}

// Literal field names keep "Prev. Company" and "Prev. Status" flat in MongoDB.
// Check only the contact cells we read. Concurrent agent work remains untouched.
function operation(scope, lead, guard, changes) {
  const conditions = guard.map(field => {
    const value = { $getField: { field, input: '$$ROOT' } };
    return Object.hasOwn(lead, field)
      ? { $eq: [value, { $literal: lead[field] }] }
      : { $eq: [{ $type: value }, 'missing'] };
  });
  const update = changes.map(({ field, value }) => ({
    $replaceWith: { $setField: { field, input: '$$ROOT', value: { $literal: value } } }
  }));
  return { updateOne: { filter: { _id: lead._id, ...scope, $expr: { $and: conditions } }, update } };
}

function buildPlan(leads, stored, scope, csv, spec, signature) {
  const { mapping, keys = [] } = spec;
  check(Array.isArray(mapping) && mapping.length > 0 && mapping.length <= fields.length,
    'Choose at least one contact field to change.');
  const validIndex = i => csv && Number.isInteger(i) && i >= 0 && i < csv.columns.length;
  const targets = new Set();
  const guard = new Set();
  for (const item of mapping) {
    check(fields.includes(item?.field) && !targets.has(item.field), 'Choose each contact field only once.');
    targets.add(item.field);
    guard.add(item.field);
    if (csv) check(validIndex(item.index), 'Choose a valid CSV column.');
    else {
      check(stored.includes(item.source), 'Select a stored contact column.');
      guard.add(item.source);
    }
  }
  if (csv) {
    check(Array.isArray(keys) && keys.length >= 1 && keys.length <= 2 &&
      keys.every(k => stored.includes(k?.field) && validIndex(k.index)), 'Choose the columns that identify a contact.');
    for (const key of keys) guard.add(key.field);
    signature.update(JSON.stringify(csv.columns.map(c => c.header)));
    for (const row of csv.rows) signature.update(JSON.stringify(row));
  }
  const { matches, skipped } = csv ? matchRows(leads, csv, keys) : {};
  const summary = {
    total: leads.length, matched: 0, assignedChanges: 0, changed: 0, blankCells: 0,
    skipped, samples: [], counts: mapping.map(m => ({ field: m.field, changes: 0, overwrites: 0 }))
  };
  const watched = [...guard];
  const edits = [];
  for (const [i, lead] of leads.entries()) {
    signature.update(JSON.stringify([lead._id, lead.assignedTo, watched.map(k => [Object.hasOwn(lead, k), lead[k]])]));
    if (csv && !matches[i]) continue;
    summary.matched++;
    const changes = [];
    for (const [j, item] of mapping.entries()) {
      const value = csv ? matches[i][item.index] : lead[item.source];
      if (!text(value) || !String(value).trim()) {
        summary.blankCells++;
        continue;
      }
      const before = lead[item.field];
      if (before === value) continue;
      check(before == null || text(before), 'A destination contains non-text data. Choose a different field.');
      changes.push({ field: item.field, before, value });
      summary.counts[j].changes++;
      if (String(before ?? '').trim()) summary.counts[j].overwrites++;
    }
    if (!changes.length) continue;
    if (lead.assignedTo) summary.assignedChanges++;
    if (summary.samples.length < 5) {
      summary.samples.push({
        name: sample(lead.Name), phone: sample(lead.Phone),
        changes: changes.map(c => ({ field: c.field, before: sample(c.before), after: sample(c.value) }))
      });
    }
    summary.changed++;
    edits.push({ lead, changes });
  }
  return { edits, summary, watched, token: signature.digest('hex') };
}

export function registerLeadRemap(app, authAdmin, upload, collection, secret) {
  app.get('/admin/leads/remap/options', authAdmin, async (req, res) => {
    try {
      const batches = await collection().aggregate([
        { $match: { listName: { $type: 'string', $ne: '' }, customId: { $type: 'string', $ne: '' } } },
        { $group: { _id: '$listName', ids: { $addToSet: '$customId' } } },
        { $sort: { _id: 1 } }
      ]).toArray();
      res.set('Cache-Control', 'no-store').json(batches.map(b => ({ listName: b._id, ids: b.ids.sort() })));
    } catch {
      res.status(500).json({ error: 'Could not load uploaded lists.' });
    }
  });

  app.post('/admin/leads/remap/:action', authAdmin, upload.single('file'), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const { action } = req.params;
    let writing = false;
    try {
      check(['inspect', 'preview', 'apply'].includes(action), 'Invalid remap action.');
      const { listName, customId, specification, token } = req.body;
      check([listName, customId].every(v => typeof v === 'string' && v.trim()), 'Select a list and a Custom ID.');
      const scope = { listName, customId };
      const leads = await collection().find(scope, { projection: { history: 0, notes: 0, callback: 0 } })
        .sort({ _id: 1 }).toArray();
      check(leads.length, 'No contacts match this list and Custom ID.', 404);
      const stored = storedColumns(leads);
      if (action === 'inspect') {
        return res.json({
          total: leads.length, assigned: leads.filter(l => l.assignedTo).length, fields, stored,
          samples: leads.slice(0, 3).map(lead => stored.map(key => sample(lead[key])))
        });
      }
      let spec;
      try { spec = JSON.parse(specification); } catch { return res.status(400).json({ error: 'Invalid mapping.' }); }
      check(spec && ['stored', 'csv'].includes(spec.mode) && (spec.mode === 'csv') === !!req.file,
        'Choose stored fields or attach the original CSV.');
      const csv = req.file ? await parseContacts(req.file.path, { rawRows: true }) : null;
      const signature = createHmac('sha256', secret)
        .update(JSON.stringify(['lead-remap', req.user.id, scope, spec]));
      const plan = buildPlan(leads, stored, scope, csv, spec, signature);
      if (action === 'preview') return res.json({ ...plan.summary, token: plan.token });

      check(token === plan.token, 'The contacts, file or mapping changed. Preview again before applying.', 409);
      check(plan.edits.length, 'There are no changes to apply.');
      let updated = 0;
      writing = true;
      for (let start = 0; start < plan.edits.length; start += 500) {
        const ops = plan.edits.slice(start, start + 500)
          .map(({ lead, changes }) => operation(scope, lead, plan.watched, changes));
        const result = await collection().bulkWrite(ops);
        updated += result.modifiedCount;
      }
      res.json({ updated, conflicts: plan.edits.length - updated });
    } catch (error) {
      if ([400, 404, 409].includes(error.status)) return res.status(error.status).json({ error: error.message });
      console.error('Lead remap failed:', error.name, error.code);
      res.status(500).json({ error: writing
        ? 'Some contacts may have changed. Inspect the list before trying again.'
        : 'Could not read the contacts or CSV.' });
    } finally {
      if (req.file) await unlink(req.file.path).catch(error => console.error('CSV cleanup failed:', error.code));
    }
  });
}
