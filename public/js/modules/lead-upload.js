import { CONFIG } from './config.js';
import { fetchWithAuth } from './auth.js';
import { showToast } from './utils.js';

export function initializeLeadUpload(afterUpload) {
    const fileInput = document.getElementById('upload-csv-file');
    const list = document.getElementById('upload-list-name');
    const batch = document.getElementById('upload-custom-id');
    const submit = document.getElementById('upload-leads-btn');
    const panel = document.getElementById('upload-mapping');
    const rows = document.getElementById('mapping-rows');
    const sample = document.getElementById('mapping-sample');
    const feedback = document.getElementById('mapping-feedback');
    const reset = document.getElementById('reset-mapping');
    let preview;
    let controller;
    let selects = [];

    function message(text, error = false) {
        feedback.textContent = text;
        feedback.classList.toggle('mapping-error', error);
    }

    function validate() {
        const used = new Set();
        let issue = '';
        let skipped = 0;
        for (const [index, select] of selects.entries()) {
            select.removeAttribute('aria-invalid');
            if (select.value === 'skip') { skipped++; continue; }
            const field = select.value === 'keep' ? preview.columns[index].header.trim() : select.value;
            if (used.has(field.toLowerCase())) {
                issue = 'More than one column maps to “' + field + '”. Choose another field or skip a column.';
                select.setAttribute('aria-invalid', 'true');
            }
            used.add(field.toLowerCase());
        }
        if (!selects.some(select => select.value === 'Phone')) issue ||= 'Choose a CSV column for Phone to continue.';
        submit.disabled = Boolean(issue);
        const summary = used.size + ' columns to import · ' + skipped + ' skipped';
        message(issue || summary + (selects.some(select => select.value === 'Name') ? '' : ' · No Name mapped. Contacts will display as “No name”.'), !!issue);
        return !issue;
    }

    function showSamples() {
        const values = preview.samples[Number(sample.value)];
        rows.querySelectorAll('.mapping-value').forEach((node, i) => {
            node.textContent = values[i] || '—';
        });
    }

    function renderMapping() {
        rows.replaceChildren();
        selects = preview.columns.map((column, index) => {
            const line = document.createElement('div');
            line.className = 'mapping-line';
            const label = document.createElement('label');
            label.textContent = (index + 1) + '. ' + (column.header.trim() || 'Unnamed column');
            label.htmlFor = 'map-column-' + index;
            const value = document.createElement('span');
            value.className = 'mapping-value';
            const select = document.createElement('select');
            select.id = label.htmlFor;
            select.className = 'form-input';
            if (column.locked) {
                select.add(new Option('Initial DNC (required)', column.target));
                select.disabled = true;
            } else {
                for (const field of preview.fields) select.add(new Option(field, field));
                if (column.canKeep && !preview.fields.includes(column.header.trim())) {
                    select.add(new Option('Keep original', 'keep'));
                }
                select.add(new Option('Skip column', 'skip'));
            }
            select.value = column.target;
            select.onchange = validate;
            line.append(label, value, select);
            rows.append(line);
            return select;
        });
        showSamples();
        validate();
    }

    async function send(path, body, signal) {
        const response = await fetchWithAuth(CONFIG.API_BASE_URL + '/admin/upload' + path, {
            method: 'POST', body, signal
        });
        if (response.status === 413) throw new Error('File too large. Choose a smaller CSV.');
        const result = await response.json().catch(() => null);
        if (!response.ok || !result) throw new Error(result?.error || 'Could not read the server response. Please try again.');
        return result;
    }

    function clear() {
        controller?.abort();
        preview = null;
        selects = [];
        rows.replaceChildren();
        panel.hidden = true;
        submit.disabled = true;
        message('');
    }

    sample.onchange = showSamples;
    reset.onclick = renderMapping;
    fileInput.onchange = async () => {
        clear();
        const file = fileInput.files[0];
        if (!file) return;
        controller = new AbortController();
        const { signal } = controller;
        const body = new FormData();
        body.append('file', file);
        message('Reading CSV columns…');
        try {
            const data = await send('/preview', body, signal);
            if (signal.aborted) return;
            preview = data;
            const dnc = data.columns.some(column => column.locked) ? ' · ' + data.dncCount.toLocaleString() + ' Do Not Call' : '';
            document.getElementById('mapping-count').textContent = data.count.toLocaleString() + (data.count === 1 ? ' contact' : ' contacts') + dnc;
            sample.replaceChildren(...data.samples.map((_, i) => new Option('Sample ' + (i + 1), String(i))));
            renderMapping();
            panel.hidden = false;
        } catch (err) {
            if (!signal.aborted) message(err.message, true);
        }
    };

    submit.onclick = async () => {
        if (submit.disabled || !preview || !validate()) return;
        if (!batch.value.trim()) { message('Enter a Custom ID to upload.', true); batch.focus(); return; }
        const body = new FormData();
        body.append('listName', list.value);
        body.append('customId', batch.value.trim());
        body.append('file', fileInput.files[0]);
        body.append('mapping', JSON.stringify(selects.map((select, i) => ({
            header: preview.columns[i].header, target: select.value
        }))));
        const controls = [list, batch, fileInput, submit, reset, document.getElementById('add-custom-list-btn'), ...selects.filter(select => !select.disabled)];
        controls.forEach(control => { control.disabled = true; });
        message('Uploading contacts…');
        try {
            const result = await send('', body);
            fileInput.value = '';
            clear();
            message(result.message);
            showToast(result.message, 'success');
            afterUpload();
        } catch (err) {
            message(err.message, true);
        } finally {
            controls.forEach(control => { control.disabled = false; });
            submit.disabled = !preview;
        }
    };
}
