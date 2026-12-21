import { CONFIG } from './config.js';
import { fetchWithAuth } from './auth.js';
import { showToast } from './utils.js';

export function initializeLeadAssignment(readFilters, refresh) {
    const view = document.getElementById('admin-view-leads');
    const mode = document.getElementById('lead-selection-mode');
    const quantity = document.getElementById('lead-quantity');
    const destination = document.getElementById('reassign-lead-agent');
    const sourceAgent = document.getElementById('lead-filter-agent');
    const submit = document.getElementById('reassign-selected-leads-btn');
    const summary = document.getElementById('lead-selection-summary');
    let applied = '';
    let total = 0;
    let busy = false;

    function update() {
        const manual = mode.value === 'checked';
        const numbered = mode.value === 'first';
        document.getElementById('lead-quantity-field').hidden = !numbered;
        quantity.max = total;
        const count = manual ? view.querySelectorAll('.filtered-lead-checkbox:checked').length
            : numbered ? quantity.valueAsNumber : total;
        const valid = Number.isSafeInteger(count) && count > 0 && count <= total;
        const stale = applied && applied !== readFilters().toString();
        const action = destination.value === 'unassigned' ? 'Unassign' : 'Assign';
        submit.disabled = busy || !valid || !destination.value || !!stale;
        submit.textContent = busy ? 'Saving…' : valid && !stale ? `${action} ${count.toLocaleString()}` : action;
        const matches = `${total.toLocaleString()} matching leads`;
        const order = document.getElementById('lead-sort-order').value === 'asc' ? 'oldest' : 'newest';
        if (stale) summary.textContent = 'Filters changed. Click Filter to update the results before assigning.';
        else if (!total) summary.textContent = '';
        else if (manual) summary.textContent = `${matches} · ${count} checked on this page. Choose First N matches or All matches to assign across pages.`;
        else if (!valid) summary.textContent = `Enter a whole number from 1 to ${total.toLocaleString()}. Selection starts with the ${order} match.`;
        else summary.textContent = `${count.toLocaleString()} of ${matches} across all pages, ${order} first.`;
        if (!manual && total && !stale && !sourceAgent.value) {
            summary.textContent += ' This includes assigned leads. Filter by Unassigned to distribute fresh batches.';
        }
        return { manual, count, action };
    }

    function syncCheckboxes() {
        const manual = mode.value === 'checked';
        view.querySelectorAll('#select-all-filtered-leads, .filtered-lead-checkbox').forEach(box => {
            box.disabled = !manual;
            if (!manual) box.checked = false;
        });
        update();
    }

    mode.addEventListener('change', syncCheckboxes);
    view.addEventListener('input', update);
    view.addEventListener('change', update);
    submit.addEventListener('click', async () => {
        const { manual, count, action } = update();
        if (submit.disabled) return;
        const filters = new URLSearchParams(applied);
        const newUserId = destination.value;
        const target = newUserId === 'unassigned' ? 'back to the pool' : 'to ' + destination.selectedOptions[0].textContent;
        const source = sourceAgent.selectedOptions[0]?.textContent || 'All agents';
        const scope = [
            filters.get('pool') === 'excluded' ? 'Excluded leads' : 'Regular leads',
            filters.get('listName') || 'All lists', filters.get('customId') || 'All Custom IDs', source
        ].join(' · ');
        const selection = manual ? 'Checked rows on this page' : summary.textContent;
        const warning = 'This resets current dispositions, notes, scheduled callbacks and language. History is kept.';
        const label = count === 1 ? 'lead' : 'leads';
        if (!confirm(`${action} ${count.toLocaleString()} ${label} ${target}?\n\n${scope}\n${selection}\n\n${warning}`)) return;

        const path = manual ? '/admin/leads/reassign' : '/admin/leads/reassign-filtered?' + applied;
        const body = manual
            ? { newUserId, leadIds: Array.from(view.querySelectorAll('.filtered-lead-checkbox:checked'), box => box.value) }
            : { newUserId, quantity: count, expectedTotal: total };
        busy = true;
        update();
        try {
            const resp = await fetchWithAuth(CONFIG.API_BASE_URL + path, {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
            });
            const result = await resp.json();
            if (!resp.ok || !result.success) {
                showToast(result.error || 'Could not update assignments.', 'error');
                if (resp.status === 400) return;
            } else {
                const skipped = result.skipped ? ` ${result.skipped} no longer matched and were skipped.` : '';
                showToast(`Updated ${(result.updated ?? count).toLocaleString()} leads.${skipped}`, result.skipped ? 'info' : 'success');
            }
        } catch {
            showToast('Could not confirm the result. Check assignments before retrying.', 'error');
        } finally {
            busy = false;
            update();
        }
        mode.value = 'checked';
        quantity.value = '';
        destination.value = '';
        refresh();
    });

    return {
        update,
        setResults(filters, matches) {
            applied = filters;
            total = matches;
            syncCheckboxes();
        }
    };
}
