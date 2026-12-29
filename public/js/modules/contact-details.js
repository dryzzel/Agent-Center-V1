import { escapeHtml } from './utils.js';

// Keep assignment, session and call history data out of the contact card.
const internal = new Set([
    '_id', 'listname', 'customid', 'assignedto', 'timestamp', 'disposition',
    'history', 'notes', 'callback', 'callbackdate', 'language', 'agent', 'originalindex',
    'createdat', 'updatedat', 'assignedat', 'password', 'token', 'sessionid', 'constructor', 'prototype'
]);
const onCard = new Set([
    'Name', 'Phone', 'Address', 'Date Sent', 'Email or Second Phone',
    'Product', 'Prev. Status', 'Call Log', 'Comments'
]);

function* extraFields(row) {
    for (const [key, value] of Object.entries(row)) {
        const name = key.trim();
        if (!name || name.startsWith('_') || name.startsWith('$') ||
            internal.has(name.split('.')[0].replace(/[ _-]/g, '').toLowerCase())) continue;
        if (onCard.has(key) || (key === 'Email' && !row['Email or Second Phone']) ||
            (key === 'Date' && !row['Date Sent']) ||
            (key === 'Appointment date' && !row['Date Sent'] && !row.Date)) continue;
        if (!['string', 'number', 'boolean'].includes(typeof value) || !String(value).trim()) continue;

        yield { label: name.replace(/_/g, ' '), value: String(value).trim() };
    }
}

// Defer formatting long lists and notes until the agent opens this contact.
export function hasContactDetails(row) {
    return !extraFields(row).next().done;
}

function sectionFor(label) {
    if (/^(agent|personal)[ -]*(?:\d+[ -]*)?notes?\b/i.test(label) || /^notes? \d+$/i.test(label)) return 'notes';
    if (/phone|mobile|telephone/i.test(label)) return 'phones';
    if (/address/i.test(label) && !/e[ -]?mail/i.test(label)) return 'addresses';
    if (/\bname\b|aliases/i.test(label)) return 'names';
    return 'other';
}

function formatValue(value, section) {
    // Keep each type/score with its number, and preserve commas within addresses.
    if (section === 'phones' || section === 'addresses') {
        const items = value.split(/[;\r\n]+/).map(item => item.trim()).filter(Boolean);
        if (items.length > 1) return '<ul>' + items.map(item => '<li>' + escapeHtml(item) + '</li>').join('') + '</ul>';
    }
    return escapeHtml(value);
}

export function contactDetails(row) {
    const titles = { notes: 'Agent notes', phones: 'Phone numbers', addresses: 'Addresses', names: 'Names', other: 'Other details' };
    const groups = { notes: [], phones: [], addresses: [], names: [], other: [] };
    for (const { label, value } of extraFields(row)) {
        const section = sectionFor(label);
        const content = formatValue(value, section);
        if (section === 'notes') {
            const heading = /^agent notes$/i.test(label) ? '' : '<strong>' + escapeHtml(label) + '</strong>';
            groups.notes.push(heading + '<p>' + content + '</p>');
        } else {
            groups[section].push('<dt>' + escapeHtml(label) + '</dt><dd>' + content + '</dd>');
        }
    }
    return Object.entries(groups).filter(([, items]) => items.length)
        .map(([section, items]) => {
            const body = section === 'notes' ? items.join('') : '<dl>' + items.join('') + '</dl>';
            return `<section class="details-${section}"><h3>${titles[section]}</h3>${body}</section>`;
        })
        .join('');
}

export function openContactDetails(row) {
    const dialog = document.getElementById('contactDetailsModal');
    const title = document.getElementById('contactDetailsName');
    const content = document.getElementById('contactDetailsBody');
    title.textContent = [row.Name, row.Phone].filter(Boolean).join(' · ');
    content.innerHTML = contactDetails(row);
    dialog.onclose = () => {
        if (dialog.open) return;
        title.textContent = '';
        content.replaceChildren();
    };
    dialog.showModal();
    content.scrollTop = 0;
}
