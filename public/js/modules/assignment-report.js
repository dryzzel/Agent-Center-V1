import { fetchWithAuth } from './auth.js';
import { CONFIG } from './config.js';
import { escapeHtml } from './utils.js';

const format = new Intl.NumberFormat('en-US');

export function initializeAssignmentReport() {
    const tabs = [...document.querySelectorAll('#admin-view-leads [role="tab"]')];
    const panel = document.getElementById('assignments-panel');
    const table = document.getElementById('assignment-table');
    const body = table.tBodies[0];
    const status = document.getElementById('assignment-status');
    const search = document.getElementById('assignment-search');
    const button = document.getElementById('refresh-assignments');
    let agents = [];
    let request;

    function render() {
        const term = search.value.trim().toLowerCase();
        const visible = agents.filter(agent => agent.username.toLowerCase().includes(term));
        const total = visible.reduce((sum, agent) => sum + agent.total, 0);
        table.hidden = !visible.length;
        status.textContent = visible.length
            ? `${format.format(total)} assigned ${total === 1 ? 'lead' : 'leads'} · ${visible.length} ${visible.length === 1 ? 'agent' : 'agents'}`
            : agents.length ? 'No agents match your search.' : 'No agent accounts yet.';
        body.innerHTML = visible.map(agent => {
            const lists = agent.lists.map(({ listName, count }) =>
                `<li><span>${escapeHtml(listName || 'No list')}</span><strong>${format.format(count)}</strong></li>`
            ).join('');
            return `<tr>
                <th scope="row">${escapeHtml(agent.username)}</th>
                <td class="assignment-total">${format.format(agent.total)}</td>
                <td>${lists ? '<ul>' + lists + '</ul>' : '<span class="dashboard-date">No leads assigned</span>'}</td>
            </tr>`;
        }).join('');
    }

    async function refresh() {
        request?.abort();
        request = new AbortController();
        const { signal } = request;
        button.disabled = search.disabled = true;
        table.hidden = true;
        body.replaceChildren();
        status.textContent = 'Loading list assignments…';
        try {
            const response = await fetchWithAuth(`${CONFIG.API_BASE_URL}/admin/leads/assignments`, { signal });
            if (!response.ok) throw new Error('Could not load list assignments');
            const data = await response.json();
            if (signal.aborted) return;
            agents = data.agents;
            render();
            search.disabled = false;
        } catch {
            if (!signal.aborted) status.textContent = 'Could not load assignments. Select Refresh to try again.';
        } finally {
            if (!signal.aborted) button.disabled = false;
        }
    }

    function select(tab) {
        for (const item of tabs) {
            const active = item === tab;
            item.setAttribute('aria-selected', String(active));
            item.tabIndex = active ? 0 : -1;
            document.getElementById(item.getAttribute('aria-controls')).hidden = !active;
        }
        if (panel.hidden) request?.abort();
        else refresh();
    }

    for (const tab of tabs) {
        tab.onclick = () => select(tab);
        tab.onkeydown = event => {
            if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
            event.preventDefault();
            const next = event.key === 'Home' ? tabs[0] : event.key === 'End' ? tabs[1] : tabs.find(t => t !== tab);
            next.focus();
            select(next);
        };
    }
    search.oninput = render;
    button.onclick = refresh;
    return { showLeads: () => select(tabs[0]), isVisible: () => panel.offsetWidth > 0, refresh };
}
