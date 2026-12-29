import { escapeHtml } from './utils.js';

// Keep assignment, session and call history data out of the contact card.
const internal = new Set([
    '_id', 'listname', 'customid', 'assignedto', 'timestamp', 'disposition',
    'history', 'notes', 'callback', 'callbackdate', 'language', 'agent', 'originalindex',
    'createdat', 'updatedat', 'assignedat', 'password', 'token', 'constructor', 'prototype'
]);
const onCard = new Set([
    'Name', 'Phone', 'Address', 'Date Sent', 'Email or Second Phone',
    'Product', 'Prev. Status', 'Call Log', 'Comments'
]);

export function contactDetails(row) {
    const agentNotes = typeof row['Agent notes'] === 'string' ? row['Agent notes'].trim() : '';
    const groups = new Map([
        ['Names', []], ['Phone numbers', []], ['Addresses', []], ['Other details', []]
    ]);
    for (const [key, value] of Object.entries(row)) {
        if (key === 'Agent notes' && agentNotes) continue;
        if (key.startsWith('_') || key.startsWith('$') || internal.has(key.split('.')[0].toLowerCase())) continue;
        if (onCard.has(key) || (key === 'Email' && !row['Email or Second Phone']) ||
            (key === 'Date' && !row['Date Sent']) ||
            (key === 'Appointment date' && !row['Date Sent'] && !row.Date)) continue;
        if (!['string', 'number', 'boolean'].includes(typeof value) || !String(value).trim()) continue;

        const label = key.replace(/_/g, ' ');
        const section = /phone|mobile|telephone/i.test(label) ? 'Phone numbers'
            : /address/i.test(label) && !/email/i.test(label) ? 'Addresses'
            : /\bname\b/i.test(label) ? 'Names' : 'Other details';
        // Preserve phone types, scores and punctuation. Never auto-dial an alternative.
        const items = section === 'Phone numbers' || section === 'Addresses'
            ? String(value).split(/;\s*|\r?\n/).filter(item => item.trim()) : [value];
        const content = items.length > 1
            ? '<ul>' + items.map(item => '<li>' + escapeHtml(item) + '</li>').join('') + '</ul>'
            : escapeHtml(value);
        groups.get(section).push('<div class="row-item"><span class="label">' +
            escapeHtml(label) + '</span><div class="contact-value">' + content + '</div></div>');
    }
    const notes = agentNotes ? '<h4>Agent notes</h4><div class="contact-value">' +
        escapeHtml(agentNotes) + '</div>' : '';
    const body = notes + [...groups].filter(([, fields]) => fields.length)
        .map(([title, fields]) => '<h4>' + title + '</h4>' + fields.join('')).join('');
    if (!body) return '';
    return '<details class="contact-details"><summary><span>Show all details</span>' +
        '<span>Hide details</span></summary>' + body + '</details>';
}
