import assert from 'node:assert/strict';
import test from 'node:test';
import express from 'express';
import { ObjectId } from 'mongodb';
import { historySummary, normalizedPhone, crmAppointments, registerContactHistory } from '../lib/contact-history.js';

test('agents and admins share five CRM slots, with live FIFO positions and disconnect cleanup', { timeout: 12000 }, async t => {
  const app = express();
  const id = new ObjectId();
  const auth = (req, res, next) => { req.user = { id: id.toString() }; next(); };
  const running = [];
  let active = 0, peak = 0;
  registerContactHistory(app, () => ({ findOne: async () => ({ Phone: '2125550123', history: [] }) }),
    auth, auth, async () => {
      active++;
      peak = Math.max(peak, active);
      try { return await new Promise((resolve, reject) => running.push({ resolve, reject })); }
      finally { active--; }
    });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const base = 'http://127.0.0.1:' + server.address().port;
  async function open(role) {
    const controller = new AbortController();
    const response = await fetch(base + '/' + role + '/leads/' + id + '/appointments',
      { headers: { Accept: 'application/x-ndjson' }, signal: controller.signal });
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    let buffered = '';
    return { close: () => controller.abort(), next: async () => {
      while (!buffered.includes('\n')) {
        const chunk = await reader.read();
        assert.ok(!chunk.done);
        buffered += chunk.value;
      }
      const i = buffered.indexOf('\n');
      const event = JSON.parse(buffered.slice(0, i));
      buffered = buffered.slice(i + 1);
      return event;
    } };
  }
  const first = [];
  for (let i = 0; i < 5; i++) {
    first.push(await open(i % 2 ? 'admin' : 'agent'));
    assert.equal((await first[i].next()).type, 'loading');
  }
  const sixth = await open('agent'), seventh = await open('admin'), eighth = await open('agent');
  for (const [index, request] of [sixth, seventh, eighth].entries()) {
    assert.deepEqual(await request.next(), { type: 'queued', position: index + 1 });
  }
  assert.equal(running.length, 5);
  assert.equal((await fetch(base + '/agent/leads/' + id + '/history-summary')).status, 200);
  seventh.close();
  assert.deepEqual(await eighth.next(), { type: 'queued', position: 2 });
  running[0].reject(new Error('upstream down'));
  assert.equal((await first[0].next()).type, 'error');
  // Only changed positions need to be displayed.
  let update = await sixth.next();
  while (update.type === 'queued') update = await sixth.next();
  assert.equal(update.type, 'loading');
  assert.deepEqual(await eighth.next(), { type: 'queued', position: 1 });
  const data = { status: 'ok', appointments: [] };
  running[1].resolve(data);
  assert.equal((await eighth.next()).type, 'loading');
  assert.equal(peak, 5);
  assert.equal(running.length, 7);
  for (const job of running.slice(2)) job.resolve(data);
  assert.deepEqual(await sixth.next(), { type: 'result', data });
  assert.deepEqual(await eighth.next(), { type: 'result', data });
});

test('history groups labels for one lead and preserves individual events', () => {
  const history = [
    { disposition: 'ND/SD', note: 'first agent', timestamp: '2026-12-01' },
    { disposition: 'Do Not Call', timestamp: '2026-12-02' },
    { disposition: 'nd/sd', note: 'second agent', timestamp: '2026-12-04' },
    { disposition: 'DNC', timestamp: '2026-12-03' }
  ];
  const result = historySummary({ DISPOSITION: 'Callback', history });
  assert.deepEqual(result.dispositions, ['Callback', 'Next Day / Same Day', 'Do Not Call']);
  assert.equal(result.events.length, 4);
  assert.equal(result.events[0].note, 'second agent');
  assert.deepEqual(historySummary({ DISPOSITION: ' ', history: null }), { dispositions: [], events: [] });
});

test('matches full normalized phones and keeps distinct appointments in scheduled order', async () => {
  for (const value of ['2125550123', '(212) 555-0123', '212-555-0123', '12125550123', '+12125550123']) {
    assert.equal(normalizedPhone(value), '+12125550123');
  }
  const baseline = { cPhone: '(212) 555-0123', stage: 'Demo', cCompany: 'Prestige', cApptConfirmed: null,
    cAppointmentDate: '2026-12-04', cAppointmenttime: '10:00 AM' };
  const result = await crmAppointments('2125550123', async (entity, where) => {
    if (entity === 'Lead') {
      assert.deepEqual(where[0].value.map(filter => filter.value), ['12125550123', '2125550123']);
      return [{ id: 'a' }, { id: 'b' }];
    }
    assert.deepEqual(where[0].value, ['a', 'b']);
    return [{ ...baseline, id: '1' }, { ...baseline, id: '1' },
      { ...baseline, id: '2', cAppointmenttime: '2:00 PM' },
      { ...baseline, id: '3', cPhone: '+442125550123' }];
  });
  assert.deepEqual(result.appointments.map(x => x.time), ['2:00 PM', '10:00 AM']);
  assert.equal(result.appointments[0].confirm, null);
  assert.equal((await crmAppointments('incomplete', () => assert.fail())).status, 'invalidPhone');
  assert.deepEqual((await crmAppointments('+442079460123', async (entity, where) => {
    assert.equal(entity, 'Lead');
    assert.deepEqual(where[0].value.map(filter => filter.value), ['442079460123']);
    return [];
  })).appointments, []);
});

test('agent reads enforce assignment before lookup, and CRM failure is independent of summary', async t => {
  const id = new ObjectId(), agentId = new ObjectId(), otherId = new ObjectId();
  const auth = (req, res, next) => { req.user = { id: agentId.toHexString() }; next(); };
  let owner = otherId, lookups = 0;
  const app = express();
  registerContactHistory(app, () => ({ findOne: async filter => filter._id.equals(id) &&
    (!filter.assignedTo || owner.equals(filter.assignedTo)) ? { Phone: '2125550123', history: [] } : null }),
  auth, auth, async () => { lookups++; throw new Error('upstream timeout'); });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const get = (role, section, key = id) => fetch('http://127.0.0.1:' + server.address().port + '/' + role + '/leads/' + key + '/' + section);
  for (const section of ['history', 'history-summary', 'appointments']) assert.equal((await get('agent', section)).status, 404);
  assert.equal(lookups, 0);
  assert.equal((await get('admin', 'history-summary')).status, 200);
  assert.equal((await get('admin', 'appointments')).status, 503);
  owner = agentId;
  assert.equal((await get('agent', 'history-summary')).status, 200);
  assert.equal((await get('agent', 'history')).status, 200);
  assert.equal((await get('agent', 'history-summary', 'invalid')).status, 400);
});
