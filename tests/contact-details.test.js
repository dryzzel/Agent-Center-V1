import test from 'node:test';
import assert from 'node:assert/strict';
import { contactDetails } from '../public/js/modules/contact-details.js';

test('ordinary cards have no empty panel or internal lead fields', () => {
  assert.equal(contactDetails({
    _id: 'internal', listName: 'List', customId: 'Batch', assignedTo: 'id', agent: 'agent',
    Name: 'Example', Phone: '123', Email: 'example@example.org', Address: 'Example St',
    'Appointment date': 'today', Product: 'test', 'Prev. Status': 'test',
    DISPOSITION: 'NA', notes: 'private', history: [{ note: 'private' }], Timestamp: 'today',
    callback: 'later', language: 'English', 'Extra phone': '   ', Empty: null
  }), '');
});

test('personal notes survive changes to call notes without carrying a disposition', () => {
  const row = { 'Agent notes': 'Call after 5\nAsk for <Pat>', DISPOSITION: null, notes: '' };
  const html = contactDetails(row);
  assert.match(html, /Agent notes<\/h4>.*Call after 5\nAsk for &lt;Pat&gt;/);
  assert.equal(html, contactDetails({ ...row, notes: 'New call', DISPOSITION: 'VM' }));
});

test('details start closed and keep individual numbers, scores, addresses and custom values', () => {
  const html = contactDetails({
    Phone: '555-0100', 'Verified full name': 'Example Contact',
    'Best phone number': '555-0101', 'All known phone numbers': '555-0101 (mobile/95); 555-0102 (landline)',
    'All known addresses': 'Apt 1, Example Lane; Suite 2, Sample Road',
    'Email or Second Phone': '555-0103', Email: 'contact@example.org', Score: 0,
    '<img>': '<script>alert(1)</script>', history: 'internal'
  });
  assert.match(html, /^<details class="contact-details"><summary>/);
  assert.match(html, /Example Contact/);
  assert.match(html, /<li>555-0101 \(mobile\/95\)<\/li><li>555-0102 \(landline\)<\/li>/);
  assert.match(html, /<li>Apt 1, Example Lane<\/li><li>Suite 2, Sample Road<\/li>/);
  assert.match(html, /contact@example.org/);
  assert.match(html, />0</);
  assert.match(html, /&lt;img&gt;/);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /555-0100|555-0103|tel:|<script>|internal/);
});
