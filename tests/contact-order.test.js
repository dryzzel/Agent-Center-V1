import test from 'node:test';
import assert from 'node:assert/strict';
import { ObjectId } from 'mongodb';
import { dateAdded, orderByDateAdded } from '../public/js/modules/contact-order.js';

const idAt = iso => ObjectId.createFromTime(Date.parse(iso) / 1000).toHexString();

test('date added follows insertion, regardless of source dates or later activity', () => {
    const older = { _id: idAt('2025-01-10T12:00:00Z'), 'Appointment date': '12/01/2026', Timestamp: '2026-12-30' };
    const newer = { _id: idAt('2026-04-20T12:00:00Z'), 'Date Sent': '2022-03-01', Timestamp: '2026-04-20' };
    const rows = [newer, older];
    const sorted = orderByDateAdded(rows, 'oldest');
    assert.deepEqual(sorted, [older, newer]);
    assert.equal(sorted[0], older);
    assert.deepEqual(rows, [newer, older]);
    assert.deepEqual(orderByDateAdded(sorted, 'newest'), rows);
    assert.equal(orderByDateAdded(rows, ''), rows);
    assert.match(dateAdded(older), /2025/);
});

test('contacts in the same import second follow the ID counter, with missing IDs always last', () => {
    const first = { _id: '65ab12340000000000000009' };
    const second = { _id: '65AB1234000000000000000A' };
    const missing = {}, invalid = { _id: 'legacy', Timestamp: '2026-12-30' };
    const rows = [missing, second, invalid, first];
    assert.deepEqual(orderByDateAdded(rows, 'oldest'), [first, second, missing, invalid]);
    assert.deepEqual(orderByDateAdded(rows, 'newest'), [second, first, missing, invalid]);
    assert.equal(dateAdded(invalid), '');
});
