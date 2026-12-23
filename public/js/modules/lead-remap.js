import { CONFIG } from './config.js';
import { fetchWithAuth } from './auth.js';

function element(tag, value, className) {
    const node = document.createElement(tag);
    node.textContent = value;
    if (className) node.className = className;
    return node;
}

function options(select, items, placeholder) {
    select.replaceChildren();
    if (placeholder) select.add(new Option(placeholder, ''));
    for (const item of items) select.add(new Option(item, item));
}

function countLabel(count, word) {
    return count.toLocaleString() + ' ' + word + (count === 1 ? '' : 's');
}

export function initializeLeadRemap(refresh) {
    const dialog = document.getElementById('lead-remap');
    const el = name => document.getElementById('remap-' + name);
    const list = el('list'), batch = el('batch'), file = el('file'), mode = el('mode');
    const editor = el('editor'), review = el('review'), rows = el('rows'), status = el('status');
    const preview = el('preview'), apply = el('apply'), back = el('back');
    const body = dialog.querySelector('.remap-body');
    const scopeHint = el('scope').textContent;
    let batches, data, csv, pending, busy = false;

    function showEditor() {
        pending = null;
        editor.hidden = preview.hidden = false;
        review.hidden = apply.hidden = back.hidden = true;
        review.replaceChildren();
        body.scrollTop = 0;
    }

    function validate() {
        const selected = rows.querySelectorAll('select');
        const count = Array.from(selected).filter(s => s.value !== '').length;
        const missingKey = csv && (!el('key').value || !el('key-column').value ||
            (el('key2').value && !el('key2-column').value));
        preview.disabled = busy || !count || !!missingKey;
        if (!busy && !editor.hidden) {
            status.textContent = missingKey ? 'Choose matching columns.' : count ? countLabel(count, 'field') + ' selected' : '';
        }
    }

    async function request(path, form, message, done) {
        if (busy) return;
        busy = true;
        for (const control of [editor, back, apply, preview, el('close')]) control.disabled = true;
        status.textContent = message;
        let error;
        try {
            const resp = await fetchWithAuth(CONFIG.API_BASE_URL + '/admin/' + path,
                form ? { method: 'POST', body: form } : {});
            const result = await resp.json();
            if (!resp.ok) throw new Error(result.error || 'Request failed.');
            status.textContent = '';
            done(result);
        } catch (err) {
            error = err.message;
            if (path.endsWith('/apply')) {
                pending = null;
                back.hidden = apply.hidden = true;
                review.replaceChildren(element('h3', 'Check this batch again'),
                    element('p', 'Close and reopen Remap Columns to load the latest values before retrying.'));
                refresh();
            }
        } finally {
            busy = false;
            for (const control of [editor, back, apply, el('close')]) control.disabled = false;
            validate();
            if (error) status.textContent = error;
        }
    }

    function formData() {
        const form = new FormData();
        form.set('listName', list.value);
        form.set('customId', batch.value);
        if (file.files[0]) form.set('file', file.files[0]);
        return form;
    }

    function resetSource() {
        csv = null;
        file.value = '';
        el('file-field').hidden = mode.value !== 'csv';
        el('keys').hidden = el('fields').hidden = true;
        rows.replaceChildren();
        validate();
    }

    function inspect() {
        data = null;
        mode.value = 'stored';
        resetSource();
        el('scope').textContent = scopeHint;
        el('controls').hidden = true;
        if (!batch.value) return;
        request('leads/remap/inspect', formData(), 'Reading contacts…', result => {
            data = result;
            el('scope').textContent = `${countLabel(data.total, 'contact')} · ${data.assigned.toLocaleString()} assigned. Both pools and all agents are included. Table filters do not apply.`;
            el('controls').hidden = false;
            renderFields();
        });
    }

    function chooseList(preferredId) {
        const ids = batches.find(b => b.listName === list.value)?.ids || [];
        options(batch, ids, 'Select Custom ID');
        batch.disabled = !ids.length;
        if (ids.includes(preferredId)) batch.value = preferredId;
        inspect();
    }

    dialog.oncancel = event => { if (busy) event.preventDefault(); };
    el('close').onclick = () => dialog.close();
    dialog.onclose = () => {
        showEditor();
        batch.value = '';
        inspect();
        el('sample').replaceChildren();
    };
    document.getElementById('remap-columns-btn').onclick = async () => {
        dialog.showModal();
        options(list, [], 'Select list');
        options(batch, [], 'Select Custom ID');
        batches = [];
        await request('leads/remap/options', null, 'Loading lists…', result => {
            batches = result;
            options(list, result.map(b => b.listName), 'Select list');
            list.value = document.getElementById('lead-filter-list').value;
            if (!list.value) list.selectedIndex = 0;
        });
        if (batches.length) chooseList(document.getElementById('lead-filter-custom-id').value);
        else if (!status.textContent) status.textContent = 'No lists with Custom IDs found.';
    };
    list.onchange = () => chooseList();
    batch.onchange = inspect;

    function csvOptions(select) {
        csv.columns.forEach((col, i) => select.add(new Option(`${i + 1}. ${col.header || '(unnamed)'}`, String(i))));
    }

    function suggestKey(key) {
        const field = el(key).value;
        const select = el(key + '-column');
        select.disabled = !field;
        const matches = csv.columns.map((col, i) => col.target === field || col.header === field ? i : -1).filter(i => i >= 0);
        select.value = field && matches.length === 1 ? String(matches[0]) : '';
        validate();
    }

    mode.onchange = () => {
        resetSource();
        if (mode.value === 'stored') renderFields();
    };
    file.onchange = () => {
        csv = null;
        rows.replaceChildren();
        el('keys').hidden = el('fields').hidden = true;
        validate();
        if (!file.files.length) return;
        request('upload/preview', formData(), 'Reading CSV…', result => {
            csv = result;
            el('keys').hidden = false;
            for (const key of ['key', 'key2']) {
                options(el(key), data.stored, key === 'key' ? 'Choose a field' : 'None');
                options(el(key + '-column'), [], 'Choose a column');
                csvOptions(el(key + '-column'));
                if (key === 'key' && data.stored.includes('Phone')) el(key).value = 'Phone';
                el(key).onchange = () => suggestKey(key);
                suggestKey(key);
            }
            renderFields();
        });
    };

    function showSample() {
        const values = data.samples[el('sample').selectedIndex];
        rows.querySelectorAll('.mapping-value').forEach((cell, index) => {
            cell.textContent = values[data.stored.indexOf(data.fields[index])] || '—';
        });
    }
    el('sample').onchange = showSample;

    function renderFields() {
        el('fields').hidden = false;
        options(el('sample'), data.samples.map((_, i) => 'Contact ' + (i + 1)));
        rows.replaceChildren();
        for (const field of data.fields) {
            const row = element('div', '', 'remap-line');
            const select = document.createElement('select');
            select.dataset.field = field;
            select.setAttribute('aria-label', 'Source for ' + field);
            options(select, csv ? [] : data.stored.filter(s => s !== field), 'Keep current');
            if (csv) csvOptions(select);
            row.append(element('strong', field), element('span', '', 'mapping-value'), select);
            rows.append(row);
        }
        showSample();
        validate();
    }
    rows.onchange = el('keys').onchange = validate;

    function renderReview(result) {
        editor.hidden = preview.hidden = true;
        review.hidden = back.hidden = false;
        review.replaceChildren(
            element('h3', list.value + ' / ' + batch.value),
            element('p', `${result.changed.toLocaleString()} of ${countLabel(result.total, 'contact')} will change, including ${result.assignedChanges.toLocaleString()} already assigned.`),
            element('p', 'Assignments, progress, dispositions, notes, callbacks and history stay unchanged.')
        );
        if (result.skipped) {
            const { blank, ambiguous, unmatched } = result.skipped;
            const keys = pending.spec.keys.map(k => k.field + ' ↔ ' + csv.columns[k.index].header).join(' · ');
            review.append(element('p', 'Matched by ' + keys),
                element('p', `${result.matched} unique matches. ${csv.count - result.matched} CSV rows unused. Skipped contacts include ${blank} with blank keys, ${ambiguous} ambiguous matches and ${unmatched} with no matching row.`, 'remap-notice'));
        }
        if (result.blankCells) review.append(element('p', `Left ${countLabel(result.blankCells, 'cell')} unchanged because the source was blank.`));
        for (const [i, count] of result.counts.entries()) {
            const rule = pending.spec.mapping[i];
            const source = csv ? `CSV ${rule.index + 1}. ${csv.columns[rule.index].header}` : rule.source;
            review.append(element('p', `${source} → ${count.field} · ${countLabel(count.changes, 'change')}, ${count.overwrites.toLocaleString()} replacing existing values`));
        }
        if (result.samples.length) review.append(element('h3', 'Sample changes'));
        for (const item of result.samples) {
            const article = element('article', '');
            article.append(element('strong', [item.name, item.phone].filter(Boolean).join(' · ') || 'Unnamed contact'));
            for (const change of item.changes) {
                const line = element('div', '', 'remap-line');
                line.append(element('span', change.field), element('span', 'Before · ' + (change.before || '—')),
                    element('span', 'After · ' + change.after, 'remap-after'));
                article.append(line);
            }
            review.append(article);
        }
        apply.hidden = !result.changed;
        apply.textContent = 'Apply to ' + countLabel(result.changed, 'contact');
        body.scrollTop = 0;
    }

    preview.onclick = () => {
        const mapping = Array.from(rows.querySelectorAll('select')).filter(s => s.value !== '').map(s =>
            csv ? { field: s.dataset.field, index: Number(s.value) } : { field: s.dataset.field, source: s.value });
        const spec = { mode: mode.value, mapping };
        if (csv) spec.keys = ['key', 'key2'].filter(key => el(key).value).map(key =>
            ({ field: el(key).value, index: Number(el(key + '-column').value) }));
        const form = formData();
        form.set('specification', JSON.stringify(spec));
        request('leads/remap/preview', form, 'Comparing contacts…', result => {
            pending = { spec, form, token: result.token };
            renderReview(result);
        });
    };
    back.onclick = () => { showEditor(); validate(); };
    apply.onclick = () => {
        pending.form.set('token', pending.token);
        request('leads/remap/apply', pending.form, 'Applying changes…', result => {
            pending = null;
            apply.hidden = back.hidden = true;
            review.replaceChildren(element('h3', 'Updated ' + countLabel(result.updated, 'contact')),
                element('p', 'Agents can refresh their page to see the changes.'));
            if (result.conflicts) review.append(element('p', `Skipped ${result.conflicts} contacts that changed during the update.`, 'remap-notice'));
            refresh();
        });
    };
}
