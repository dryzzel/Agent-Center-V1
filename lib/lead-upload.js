import fs from 'node:fs';
import { pipeline } from 'node:stream/promises';
import csv from 'csv-parser';

export const fields = [
  'Name', 'Phone', 'Address', 'Product', 'Email or Second Phone', 'Email',
  'Prev. Company', 'Prev. Status', 'Date Sent', 'Call Log', 'Call Dispo', 'Comments'
];
const reserved = new Set([
  '_id', 'listname', 'customid', 'assignedto', 'timestamp', 'disposition', 'history',
  'whitepagesphones', 'whitepagesbatch',
  'notes', 'callback', 'callbackdate', 'language', 'agent', '__proto__', 'constructor', 'prototype'
]);
const normalize = name => name.trim().toLowerCase().replace(/[\s_.-]+/g, '');
// Upload-only control, never a writable contact field for remapping existing leads.
const initialDnc = 'Initial DNC';
const suggestions = new Map(fields.map(field => [normalize(field), field]));
for (const [header, field] of Object.entries({
  fullname: 'Name', contactname: 'Name', leadname: 'Name', customername: 'Name',
  telephone: 'Phone', phonenumber: 'Phone', mobile: 'Phone', cellphone: 'Phone',
  primaryphone: 'Phone', streetaddress: 'Address', emailaddress: 'Email',
  previouscompany: 'Prev. Company', previousstatus: 'Prev. Status', date: 'Date Sent'
})) suggestions.set(header, field);

export function column(header) {
  const name = header.trim();
  if (normalize(name) === 'initialdnc') return { header, target: initialDnc, canKeep: false, locked: true };
  const canKeep = !!name && !name.startsWith('$') && !name.includes('\0') &&
    !reserved.has(name.split('.')[0].toLowerCase());
  return { header, canKeep, target: suggestions.get(normalize(name)) || (canKeep ? 'keep' : 'skip') };
}

function invalid(message) {
  throw Object.assign(new Error(message), { status: 400 });
}

function destinations(columns, raw) {
  let mapping;
  try { mapping = JSON.parse(raw); } catch { invalid('Invalid column mapping. Select the file again.'); }
  if (!Array.isArray(mapping) || mapping.length !== columns.length) invalid('The CSV columns changed. Select the file again.');
  const used = new Set();
  const names = columns.map(({ header, canKeep, locked }, index) => {
    const item = mapping[index];
    if (item?.header !== header) invalid('The CSV columns changed. Select the file again.');
    if (locked) {
      if (item.target !== initialDnc) invalid('The Initial DNC column must be applied.');
      return null;
    }
    if (item.target === 'skip') return null;
    if (item.target === 'keep' ? !canKeep : !fields.includes(item.target)) invalid('Unknown contact field.');
    const name = item.target === 'keep' ? header.trim() : item.target;
    if (used.has(name.toLowerCase())) invalid('Choose each destination only once.');
    used.add(name.toLowerCase());
    return name;
  });
  if (!names.includes('Phone')) invalid('Map a CSV column to Phone.');
  return names;
}

export async function parseContacts(file, { preview, mapping, listName, customId, rawRows = false }) {
  const columns = [];
  const samples = [];
  const leads = [];
  let names;
  let count = 0;
  const dncColumns = [];
  let dncCount = 0;
  const parser = csv({
    // Index keys keep duplicate and unnamed source columns independently editable.
    mapHeaders: ({ header, index }) => {
      const field = column(header);
      if (field.locked && !rawRows) dncColumns.push(index);
      columns.push(field);
      return String(index);
    }
  });
  // Strip the UTF-8 BOM before CSV parsing so a quoted first header works too.
  const input = fs.createReadStream(file);
  await pipeline(input, async function* stripBom(chunks) {
    let first = true;
    for await (const chunk of chunks) {
      yield first && chunk.toString('utf8', 0, 3) === '\uFEFF' ? chunk.subarray(3) : chunk;
      first = false;
    }
  }, parser, async rows => {
    for await (const row of rows) {
      if (!Object.values(row).some(value => value.trim())) continue;
      if (dncColumns.length > 1) invalid('Use only one Initial DNC column.');
      if ((preview || rawRows || mapping !== undefined || dncColumns.length) && Object.keys(row).length !== columns.length) {
        invalid('Contact ' + (count + 1) + ' has a different column count than the header.');
      }
      count++;
      if (rawRows) {
        leads.push(columns.map((_, i) => row[i]));
        continue;
      }
      const dnc = dncColumns.length ? row[dncColumns[0]].trim().toLowerCase() : '';
      if (dnc && dnc !== 'dnc' && dnc !== 'do not call') {
        invalid('Contact ' + count + ' has an invalid Initial DNC value. Use DNC, Do Not Call or leave it blank.');
      }
      if (dnc) dncCount++;
      if (preview) {
        if (samples.length < 3) samples.push(columns.map((_, i) => row[i].slice(0, 200)));
        continue;
      }
      // Older API clients send the template directly, without a mapping.
      names ??= mapping === undefined ? columns.map(c => c.locked ? null : c.header) : destinations(columns, mapping);
      const contact = {};
      names.forEach((name, i) => { if (name) contact[name] = row[i]; });
      leads.push({ ...contact, listName, customId, assignedTo: null, Timestamp: new Date().toISOString(), DISPOSITION: dnc ? 'Do Not Call' : null });
    }
  });
  if (!count) invalid('The CSV needs a header and at least one contact.');
  if (rawRows) return { columns, rows: leads };
  return preview ? { columns, fields, samples, count, dncCount } : leads;
}

export function registerLeadUpload(app, authAdmin, upload, collection, findAgent) {
  function handle(preview) {
    return async (req, res) => {
      if (!req.file) return res.status(400).json({ error: 'Select a CSV file.' });
      try {
        const { listName, customId, mapping, initialAgentId } = req.body;
        if (!preview && (!listName?.trim() || !customId?.trim())) invalid('Choose a list and enter a Custom ID.');
        const result = await parseContacts(req.file.path, { preview, mapping, listName, customId });
        // Set the owner on insert. Reassigning afterward would clear the initial disposition.
        if (initialAgentId !== undefined) {
          if (!listName?.trim() || !customId?.trim() || !mapping ||
              typeof initialAgentId !== 'string' || !/^[a-f\d]{24}$/i.test(initialAgentId)) {
            invalid('Choose a list, Custom ID, column mapping and valid agent.');
          }
          const agent = await findAgent(initialAgentId);
          if (!agent || agent.role !== 'agent') invalid('The selected agent is unavailable.');
          if (await collection().findOne({ listName, customId }, { projection: { _id: 1 } })) {
            return res.status(409).json({ error: 'A batch with this list and Custom ID already exists.' });
          }
          if (preview) result.initialAgent = agent.username;
          else for (const lead of result) lead.assignedTo = agent._id;
        }
        if (preview) return res.set('Cache-Control', 'no-store').json(result);
        await collection().insertMany(result);
        res.json({ success: true, message: result.length + ' leads uploaded to ' + listName });
      } catch (err) {
        if (err.status === 400) return res.status(400).json({ error: err.message });
        console.error('Lead CSV processing failed:', err.name, err.code);
        res.status(500).json({ error: 'Could not process the CSV.' });
      } finally {
        await fs.promises.unlink(req.file.path).catch(err => console.error('CSV cleanup failed:', err.code));
      }
    };
  }
  app.post('/admin/upload/preview', authAdmin, upload.single('file'), handle(true));
  app.post('/admin/upload', authAdmin, upload.single('file'), handle(false));
}
