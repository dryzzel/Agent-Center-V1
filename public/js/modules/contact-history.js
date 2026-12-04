import { CONFIG } from './config.js';
import { fetchWithAuth } from './auth.js';

let activeRequest;

async function readAppointmentStream(response, onStatus) {
    if (!response.headers.get('content-type')?.includes('application/x-ndjson')) return response.json();
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let pending = '';
    try {
        while (true) {
            const { value, done } = await reader.read();
            if (done) throw new Error('CRM response ended early');
            pending += decoder.decode(value, { stream: true });
            const lines = pending.split('\n');
            pending = lines.pop();
            for (const line of lines) {
                const event = JSON.parse(line);
                if (event.type === 'result') return event.data;
                if (event.type === 'error') throw new Error('CRM unavailable');
                onStatus(event);
            }
        }
    } finally {
        reader.releaseLock();
    }
}

function element(tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
}

function appointmentCard(row) {
    const card = document.createElement('article');
    card.append(element('h4', [row.date || 'Date not recorded', row.time].filter(Boolean).join(' · ')));
    const fields = document.createElement('dl');
    for (const [label, value] of [['Appt Confirm', row.confirm], ['Company', row.company], ['Lead Status', row.leadStatus]]) {
        fields.append(element('dt', label), element('dd', value || 'Not recorded'));
    }
    card.append(fields);
    return card;
}

export function openContactHistory(role, id, name) {
    activeRequest?.abort();
    const request = new AbortController();
    activeRequest = request;
    const dialog = document.getElementById('leadHistoryModal');
    dialog.dataset.leadId = id;
    const summary = document.getElementById('contact-dispositions');
    const details = document.getElementById('contact-details');
    const events = document.getElementById('contact-events');
    const appointments = document.getElementById('contact-appointments');
    const retry = document.getElementById('retry-contact-appointments');
    document.getElementById('contact-history-title').textContent = name ? 'Lead history · ' + name : 'Lead history';
    details.open = false;
    details.hidden = true;
    events.replaceChildren();
    summary.textContent = 'Loading dispositions…';
    dialog.onclose = () => { if (!dialog.open) request.abort(); };
    if (!dialog.open) dialog.showModal();
    const current = () => dialog.open && !request.signal.aborted;
    async function read(resource, onStatus) {
        const url = CONFIG.API_BASE_URL + '/' + role + '/leads/' + encodeURIComponent(id) + '/' + resource;
        const headers = { Accept: onStatus ? 'application/x-ndjson' : 'application/json' };
        const response = await fetchWithAuth(url, { signal: request.signal, headers });
        if (!response.ok) throw new Error('Lookup failed');
        return onStatus ? readAppointmentStream(response, onStatus) : response.json();
    }

    read('history-summary').then(data => {
        if (!current()) return;
        summary.textContent = data.dispositions.join(' · ') || 'No previous dispositions.';
        for (const event of data.events) {
            const time = Date.parse(event.timestamp);
            const parts = [Number.isFinite(time) ? new Date(time).toLocaleString() : null,
                event.action, event.disposition, event.note];
            events.append(element('li', parts.filter(Boolean).join(' · ')));
        }
        details.hidden = !data.events.length;
    }).catch(() => { if (current()) summary.textContent = 'Unable to load disposition history.'; });

    async function loadAppointments() {
        retry.hidden = true;
        appointments.textContent = 'Loading appointments…';
        try {
            const data = await read('appointments', event => {
                if (!current()) return;
                if (event.type === 'queued') {
                    appointments.textContent = 'CRM lookup queue: you are #' + event.position + ' in line.';
                } else if (event.type === 'loading') {
                    appointments.textContent = 'Looking up appointments…';
                }
            });
            if (!current()) return;
            if (data.appointments.length) {
                appointments.replaceChildren(...data.appointments.map(appointmentCard));
            } else {
                appointments.textContent = data.status === 'invalidPhone' ? 'No usable phone number.' : 'No matching appointments.';
            }
        } catch {
            if (!current()) return;
            appointments.textContent = 'CRM unavailable.';
            retry.hidden = false;
        }
    }
    retry.onclick = loadAppointments;
    loadAppointments();
}
