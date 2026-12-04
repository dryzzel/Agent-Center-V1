import { ObjectId } from 'mongodb';
import { AppointmentQueue } from './appointment-queue.js';
import { parsePhoneNumberFromString } from 'libphonenumber-js/max';

const aliases = new Map([
  ['dc', 'Disconnected'], ['dnc', 'Do Not Call'], ['nd/sd', 'Next Day / Same Day']
]);

function displayDisposition(value) {
  const label = typeof value === 'string' ? value.trim() : '';
  return aliases.get(label.toLowerCase()) || label;
}

export function historySummary(lead) {
  const events = (Array.isArray(lead.history) ? lead.history : []).filter(Boolean).slice().reverse()
    .sort((a, b) => (Date.parse(b.timestamp) || 0) - (Date.parse(a.timestamp) || 0));
  const labels = new Map();
  for (const event of events) {
    const label = displayDisposition(event.disposition);
    const key = label.toLowerCase();
    if (label && !labels.has(key)) labels.set(key, label);
  }
  const dispositions = [...labels.values()];
  const current = displayDisposition(lead.DISPOSITION);
  if (current && !labels.has(current.toLowerCase())) dispositions.unshift(current);
  return { dispositions, events: events.map(({ action, disposition, note, timestamp }) =>
    ({ action, disposition, note, timestamp })) };
}

export function normalizedPhone(value) {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const phone = parsePhoneNumberFromString(String(value).trim(), { defaultCountry: 'US', extract: false });
  return phone?.isValid() ? phone.number : null;
}

async function crmRows(entity, where, select, signal) {
  const base = new URL(process.env.ESPO_URL);
  if (base.protocol !== 'https:' || base.username || base.password || !process.env.ESPO_API_KEY) {
    throw new Error('CRM configuration unavailable');
  }
  base.pathname = base.pathname.replace(/\/+$/, '').replace(/\/api\/v1$/, '') + '/api/v1/' + entity;
  const rows = new Map();
  for (let offset = 0; ; ) {
    base.search = new URLSearchParams({ searchParams: JSON.stringify({
      where, select, offset, maxSize: 100, orderBy: 'id', order: 'asc'
    }) }).toString();
    const response = await fetch(base, { headers: { 'X-Api-Key': process.env.ESPO_API_KEY }, redirect: 'error', signal });
    if (!response.ok) throw new Error('CRM read failed');
    const { list, total } = await response.json();
    if (!Array.isArray(list) || list.some(row => !row?.id || select.some(field => !Object.hasOwn(row, field)))) {
      throw new Error('CRM fields unavailable');
    }
    if (!list.length) {
      if (total > offset) throw new Error('Incomplete CRM results');
      break;
    }
    const prior = rows.size;
    for (const row of list) rows.set(row.id, row);
    if (rows.size === prior) throw new Error('CRM pagination stalled');
    offset += list.length;
    if (Number.isInteger(total) && total >= 0 && offset >= total) break;
  }
  return [...rows.values()];
}

function minutes(time) {
  const match = /^(\d{1,2}):(\d{2})(?::\d{2})?\s*(AM|PM)?$/i.exec(time || '');
  if (!match) return -1;
  const [, hour, minute, period] = match;
  return (period ? Number(hour) % 12 + (period.toUpperCase() === 'PM' ? 12 : 0) : Number(hour)) * 60 + Number(minute);
}

export async function crmAppointments(rawPhone, read = crmRows) {
  const phone = normalizedPhone(rawPhone);
  if (!phone) return { status: 'invalidPhone', appointments: [] };
  const digits = phone.slice(1);
  const numbers = phone.startsWith('+1') ? [digits, digits.slice(1)] : [digits];
  const signal = AbortSignal.timeout(12000);
  const leads = await read('Lead', [{ type: 'or', value: numbers.map(value =>
    ({ type: 'equals', attribute: 'phoneNumberNumeric', value })) }], ['id'], signal);
  const appointments = new Map();
  for (let i = 0; i < leads.length; i += 50) {
    const ids = leads.slice(i, i + 50).map(lead => lead.id);
    const records = await read('Opportunity', [{ type: 'in', attribute: 'cLeadId', value: ids }],
      ['id', 'cPhone', 'cAppointmentDate', 'cAppointmenttime', 'cApptConfirmed', 'cCompany', 'stage'], signal);
    for (const row of records) {
      if (normalizedPhone(row.cPhone) !== phone) continue;
      appointments.set(row.id, { date: row.cAppointmentDate, time: row.cAppointmenttime,
        confirm: row.cApptConfirmed, company: row.cCompany, leadStatus: row.stage });
    }
  }
  return { status: 'ok', appointments: [...appointments.values()].sort((a, b) =>
    (b.date || '').localeCompare(a.date || '') || minutes(b.time) - minutes(a.time)) };
}

export function registerContactHistory(app, collection, authAgent, authAdmin, lookup = crmAppointments) {
  const queue = new AppointmentQueue();

  async function sendAppointments(req, res) {
    const phone = normalizedPhone(res.locals.lead.Phone);
    const stream = req.get('Accept') === 'application/x-ndjson';
    const disconnected = new AbortController();
    res.once('close', () => disconnected.abort());
    const report = event => {
      if (stream && !res.destroyed) res.write(JSON.stringify(event) + '\n');
    };
    if (stream) {
      res.set({ 'Content-Type': 'application/x-ndjson; charset=utf-8', 'X-Accel-Buffering': 'no' });
      res.flushHeaders();
    }
    // Keep queued connections visible to proxies while upstream reads are slow.
    const heartbeat = stream ? setInterval(() => report({ type: 'waiting' }), 15000) : null;
    try {
      const data = phone ? await queue.run(() => lookup(phone), report, disconnected.signal)
        : { status: 'invalidPhone', appointments: [] };
      if (res.destroyed) return;
      if (stream) { report({ type: 'result', data }); res.end(); }
      else res.json(data);
    } catch {
      if (res.destroyed) return;
      if (stream) { report({ type: 'error' }); res.end(); }
      else res.status(503).json({ error: 'CRM unavailable' });
    } finally {
      clearInterval(heartbeat);
    }
  }

  for (const [role, authorize] of [['agent', authAgent], ['admin', authAdmin]]) {
    const route = '/' + role + '/leads/:id/';
    function loadLead(projection) {
      return async (req, res, next) => {
        if (!ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid lead ID' });
        const filter = { _id: new ObjectId(req.params.id) };
        if (role === 'agent') filter.assignedTo = new ObjectId(req.user.id);
        try {
          const lead = await collection().findOne(filter, { projection });
          if (!lead) return res.status(404).json({ error: 'Lead not found' });
          if (res.destroyed) return;
          res.set('Cache-Control', 'no-store');
          res.locals.lead = lead;
          next();
        } catch (error) { next(error); }
      };
    }
    app.get(route + 'history-summary', authorize, loadLead({ DISPOSITION: 1, history: 1 }),
      (req, res) => res.json(historySummary(res.locals.lead)));
    app.get(route + 'appointments', authorize, loadLead({ Phone: 1 }), sendAppointments);
    if (role === 'agent') app.get(route + 'history', authorize, loadLead({ history: 1 }),
      (req, res) => res.json(res.locals.lead.history || []));
  }
}
