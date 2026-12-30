import { openContactHistory } from './contact-history.js';
import { hasContactDetails, openContactDetails } from './contact-details.js';
import { dateAdded, orderByDateAdded } from './contact-order.js';
import { CONFIG } from './config.js';
import { state } from './state.js';
import { showToast, escapeHtml, phoneTelHref, showScreen } from './utils.js';
import { logout, fetchWithAuth } from './auth.js';
import { openLeadForm, copyFormToClipboard, addProductRow } from './form.js';

let performanceChart = null;

export function initializeApp() {
    document.getElementById('searchInput').addEventListener('input', () => updateContactView());
    document.getElementById('nextBtn').addEventListener('click', nextRow);
    document.getElementById('prevBtn').addEventListener('click', prevRow);

    document.getElementById('exportSummaryBtn').addEventListener('click', exportSummaryTXT);
    document.getElementById('clearHistoryBtn').addEventListener('click', clearHistory);
    document.getElementById('goToRowBtn').addEventListener('click', goToRow);
    document.getElementById('clearDispositionBtn').addEventListener('click', clearDispositionData);
    document.getElementById('logoutBtn').addEventListener('click', logout);

    document.getElementById('toggleFilterBtn').addEventListener('click', toggleFilterPanel);
    document.getElementById('applyFilterBtn').addEventListener('click', applyFilter);
    document.getElementById('selectAllBtn').addEventListener('click', selectAllDispositions);
    document.getElementById('clearFilterBtn').addEventListener('click', clearFilter);
    document.getElementById('hideFilterBtn').addEventListener('click', hideFilterPanel);
    document.getElementById('toggleCallbacksBtn').addEventListener('click', toggleCallbacksPanel);
    document.getElementById('exportCallbacksBtn').addEventListener('click', exportCallbacks);
    document.getElementById('viewHistoryBtn').addEventListener('click', () => {
        const currentLead = state.isFilterActive ? state.filteredData[state.currentIndex] : state.data[state.currentIndex];
        if (currentLead && currentLead._id) {
            openContactHistory('agent', currentLead._id, currentLead.Name);
        } else {
            showToast('No lead selected');
        }
    });

    document.getElementById('navigationContainer').style.display = 'block';
    document.getElementById('counterContainer').style.display = 'block';
    document.getElementById('clearDispositionBtn').style.display = 'block';
    document.getElementById('controls').style.display = 'flex';

    loadAgentData();
    loadUserData();
    loadCallbacks();

    // Export Summary Modal Listeners
    document.getElementById('closeExportSummaryModalBtn').addEventListener('click', () => {
        document.getElementById('exportSummaryModal').style.display = 'none';
    });

    document.getElementById('copySummaryBtn').addEventListener('click', () => {
        const content = document.getElementById('exportSummaryContent').textContent;
        navigator.clipboard.writeText(content).then(() => {
            showToast('Summary copied to clipboard', 'success');
        }).catch(err => {
            console.error('Copy error:', err);
            showToast('Failed to copy summary', 'error');
        });
    });

    // Lead Form Modal Listeners
    const openFormBtn = document.getElementById('openFormBtn');
    if (openFormBtn) openFormBtn.addEventListener('click', openLeadForm);

    const closeFormModalBtn = document.getElementById('closeFormModalBtn');
    if (closeFormModalBtn) closeFormModalBtn.addEventListener('click', () => {
        document.getElementById('leadFormModal').style.display = 'none';
    });

    const addProductBtn = document.getElementById('addProductBtn');
    if (addProductBtn) addProductBtn.addEventListener('click', addProductRow);

    const copyFormBtn = document.getElementById('copyFormBtn');
    if (copyFormBtn) copyFormBtn.addEventListener('click', copyFormToClipboard);

    // Session History Modal Listeners
    const openSessionHistoryBtn = document.getElementById('openSessionHistoryBtn');
    if (openSessionHistoryBtn) openSessionHistoryBtn.addEventListener('click', () => {
        document.getElementById('sessionHistoryModal').style.display = 'flex';
        if (window.feather) feather.replace();
    });

    const closeSessionHistoryBtn = document.getElementById('closeSessionHistoryBtn');
    if (closeSessionHistoryBtn) closeSessionHistoryBtn.addEventListener('click', () => {
        document.getElementById('sessionHistoryModal').style.display = 'none';
    });

    // Floating Dialer Listeners
    initializeDialer();
}

async function loadAgentData() {
    try {
        const resp = await fetchWithAuth(`${CONFIG.API_BASE_URL}/agent/data`);
        if (!resp.ok) {
            showToast('Error loading agent data');
            return;
        }
        const result = await resp.json();
        state.data = result.data;
        state.currentIndex = result.currentIndex || 0;
        state.lastSavedIndex = -1;
        state.isFilterActive = false;
        state.filteredData = [];
        state.contactFilters = null;
        state.availableDispositions = [];
        state.availableLists = [];
        state.availableCustomIds = [];
        extractFilterData();
        const lastLeadId = loadSavedFilters();
        if (state.contactFilters) updateContactView(lastLeadId);
        else {
            updateFilterStats();
            showRow(state.currentIndex);
            updateCurrentPosition();
        }
        updateCounters();
    } catch (err) {
        showToast('Connection error while loading data');
    }
}

function loadSavedFilters() {
    try {
        const userData = JSON.parse(localStorage.getItem(`userData_${state.currentUser.id}`) || '{}');
        const filters = userData.filters;
        if (!filters) return;

        const order = document.getElementById('filterContactOrder');
        order.value = ['oldest', 'newest'].includes(filters.order) ? filters.order : '';
        let hasActiveFilter = Boolean(order.value);

        // Restore Dispositions
        if (filters.dispositions && Array.isArray(filters.dispositions)) {
            filters.dispositions.forEach(d => {
                const cb = document.getElementById(`filter-${d}`);
                if (cb) {
                    cb.checked = true;
                    hasActiveFilter = true;
                }
            });
        }

        // Restore List
        const listSelect = document.getElementById('filterList');
        if (filters.list && listSelect) {
            listSelect.value = filters.list;
            // Verify if value was actually set (it might not exist in options anymore)
            if (listSelect.value) hasActiveFilter = true;
        }

        // Restore Custom ID
        const customSelect = document.getElementById('filterCustomId');
        if (filters.customId && customSelect) {
            customSelect.value = filters.customId;
            if (customSelect.value) hasActiveFilter = true;
        }

        if (hasActiveFilter) {
            state.contactFilters = readContactFilters();
            return filters.lastLeadId;
        }
    } catch (e) {
        console.error("Error loading saved filters", e);
    }
}

function loadUserData() {
    const userData = JSON.parse(localStorage.getItem(`userData_${state.currentUser.id}`) || '{}');
    state.historyLog = userData.history || [];
    state.sessionDispositions = userData.dispositions || {};
    updateHistory();
    updateCounters();
}

function extractFilterData() {
    const dispositionSet = new Set();
    const listSet = new Set();
    const customIdSet = new Set();

    state.data.forEach((row) => {
        // Dispositions
        const d = (row['DISPOSITION'] || '').toString().trim();
        if (d) dispositionSet.add(d);

        // List Name
        const l = (row['listName'] || '').toString().trim();
        if (l) listSet.add(l);

        // Custom ID
        const c = (row['customId'] || '').toString().trim();
        if (c) customIdSet.add(c);
    });

    state.availableDispositions = Array.from(dispositionSet).sort();
    state.availableLists = Array.from(listSet).sort();
    state.availableCustomIds = Array.from(customIdSet).sort();

    updateFilterOptions();
}

function updateFilterOptions() {
    const el = document.getElementById('filterOptions');
    const listSelect = document.getElementById('filterList');
    const customIdSelect = document.getElementById('filterCustomId');

    // Populate List Dropdown
    if (listSelect) {
        const currentList = listSelect.value;
        listSelect.innerHTML = '<option value="">All Lists</option>' +
            state.availableLists.map(l => `<option value="${escapeHtml(l)}">${escapeHtml(l)}</option>`).join('');
        listSelect.value = currentList; // Restore selection if valid
    }

    // Populate Custom ID Dropdown
    if (customIdSelect) {
        const currentId = customIdSelect.value;
        customIdSelect.innerHTML = '<option value="">All Custom IDs</option>' +
            state.availableCustomIds.map(c => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join('');
        customIdSelect.value = currentId; // Restore selection
    }

    // Populate Dispositions
    if (!state.availableDispositions.length) {
        el.innerHTML = '<p style="text-align:center;color:var(--subtext);">No dispositions in data</p>';
        return;
    }

    // Add N/A at the beginning for "Not Called" leads
    const uniqueDispos = [...new Set(state.availableDispositions)].filter(d => d && d !== 'N/A');
    const allDispositions = ['N/A', ...uniqueDispos.sort()];

    const checked = new Set(Array.from(el.querySelectorAll('input:checked'), cb => cb.value));
    el.innerHTML = allDispositions.map(d => {
        const label = d === 'N/A' ? 'N/A (Not Called)' : d;
        return `
    <div class="filter-option">
      <input type="checkbox" id="filter-${escapeHtml(d)}" value="${escapeHtml(d)}" ${checked.has(d) ? 'checked' : ''}>
      <label for="filter-${escapeHtml(d)}">${escapeHtml(label)}</label>
    </div>`;
    }).join('');
}

function toggleFilterPanel() {
    const right = document.getElementById('rightPanel');
    const callbacksList = right.querySelector('#callbacksList').parentElement;
    const filterSection = right.querySelector('.filter-section');
    const filteredContacts = right.querySelector('#filteredContactsList').parentElement;

    if (right.style.display === 'flex') {
        right.style.display = 'none';
        document.getElementById('toggleFilterBtn').textContent = '🔍 Show Filters';
    } else {
        right.style.display = 'flex';
        document.getElementById('toggleFilterBtn').textContent = '🔍 Hide Filters';
        if (state.data.length) extractFilterData();
        callbacksList.style.display = 'none';
        filterSection.style.display = 'block';
        filteredContacts.style.display = 'block';
    }
}

function selectAllDispositions() { document.querySelectorAll('#filterOptions input[type="checkbox"]').forEach(cb => cb.checked = true); }

function clearFilter() {
    document.querySelectorAll('#filterOptions input[type="checkbox"]').forEach(cb => cb.checked = false);
    document.getElementById('filterList').value = "";
    document.getElementById('filterCustomId').value = "";
    document.getElementById('filterContactOrder').value = '';
    document.getElementById('searchInput').value = '';
    state.contactFilters = null;

    // Clear from storage
    const userData = JSON.parse(localStorage.getItem(`userData_${state.currentUser.id}`) || '{}');
    delete userData.filters;
    localStorage.setItem(`userData_${state.currentUser.id}`, JSON.stringify(userData));

    updateContactView();
}

function hideFilterPanel() {
    document.getElementById('rightPanel').style.display = 'none';
    document.getElementById('toggleFilterBtn').textContent = '🔍 Show Filters';
}

function readContactFilters() {
    return {
        dispositions: Array.from(document.querySelectorAll('#filterOptions input:checked'), cb => cb.value),
        list: document.getElementById('filterList').value,
        customId: document.getElementById('filterCustomId').value,
        order: document.getElementById('filterContactOrder').value
    };
}

function applyFilter() {
    const filters = readContactFilters();
    const active = filters.dispositions.length || filters.list || filters.customId || filters.order;
    state.contactFilters = active ? filters : null;
    const key = `userData_${state.currentUser.id}`;
    const userData = JSON.parse(localStorage.getItem(key) || '{}');
    userData.filters = state.contactFilters;
    localStorage.setItem(key, JSON.stringify(userData));
    updateContactView();
}

function updateContactView(lastLeadId) {
    const search = document.getElementById('searchInput').value.trim().toLowerCase();
    const { dispositions = [], list, customId, order } = state.contactFilters || {};
    state.isFilterActive = Boolean(state.contactFilters || search);
    state.filteredData = [];
    if (state.isFilterActive) {
        const matches = state.data.filter(row => {
            if (list && String(row.listName || '').trim() !== list) return false;
            if (customId && String(row.customId || '').trim() !== customId) return false;
            const disposition = String(row.DISPOSITION || '').trim();
            const label = !disposition || disposition === 'null' ? 'N/A' : disposition;
            if (dispositions.length && !dispositions.includes(label)) return false;
            return !search || Object.values(row).some(value => String(value).toLowerCase().includes(search));
        });
        state.filteredData = orderByDateAdded(matches, order);
    }
    state.currentIndex = order && lastLeadId
        ? Math.max(0, state.filteredData.findIndex(row => row._id === lastLeadId)) : 0;
    updateFilterStats();
    updateFilteredContactsList();
    showRow(state.currentIndex);
    updateCurrentPosition();
}

function contactOrderLabel() {
    const order = state.contactFilters?.order;
    return order ? (order === 'newest' ? 'Newest first' : 'Oldest first') : '';
}

function contactFilterSummary() {
    const { dispositions = [], list, customId } = state.contactFilters || {};
    const info = [];
    if (dispositions.length) info.push(`Dispositions: ${dispositions.join(', ')}`);
    if (list) info.push(`List: ${list}`);
    if (customId) info.push(`Custom ID: ${customId}`);
    if (contactOrderLabel()) info.push(contactOrderLabel());
    return info;
}

function updateFilterStats() {
    const stats = document.getElementById('filterStats');
    const count = state.isFilterActive ? state.filteredData.length : state.data.length;
    stats.textContent = `Showing: ${count} of ${state.data.length} contacts`;
    const info = contactFilterSummary();
    if (info.length) {
        const details = document.createElement('small');
        details.textContent = info.join(' | ');
        stats.append(document.createElement('br'), details);
    }
}

function updateFilteredContactsList() {
    const list = document.getElementById('filteredContactsList');
    list.onscroll = null;
    list.replaceChildren();
    list.scrollTop = 0;
    if (!state.isFilterActive) {
        list.innerHTML = '<p style="text-align:center;color:var(--subtext);">No filtered contacts</p>';
        return;
    }
    if (!state.filteredData.length) {
        list.innerHTML = '<p style="text-align:center;color:var(--subtext);">No contacts match the filter</p>';
        return;
    }
    // Navigation uses the entire result set. Only build sidebar rows near the viewport.
    const contacts = state.filteredData;
    function appendBatch() {
        const start = list.childElementCount;
        const html = contacts.slice(start, start + 100).map((row, offset) => {
            const added = state.contactFilters?.order ? dateAdded(row) : '';
            return `
                <div class="filter-option" style="cursor:pointer;padding:8px;margin:2px 0;border-radius:4px;border:1px solid var(--border);" onclick="goToFilteredContact(${start + offset})">
                    <strong>${escapeHtml(row.Name || 'No name')}</strong><br>
                    <small>📞 ${escapeHtml(row.Phone || 'No phone')}</small><br>
                    <small class="contact-disposition">🟦 ${escapeHtml(row.DISPOSITION || 'No disposition')}</small>
                    ${added ? `<br><small style="color:var(--subtext)">Added ${added}</small>` : ''}
                </div>`;
        }).join('');
        list.insertAdjacentHTML('beforeend', html);
        if (list.childElementCount >= contacts.length) list.onscroll = null;
    }
    list.onscroll = () => {
        if (list.scrollTop + list.clientHeight >= list.scrollHeight - 200) appendBatch();
    };
    appendBatch();
}

export function goToFilteredContact(i) {
    if (!state.isFilterActive) return;
    state.currentIndex = i;
    showRow(state.currentIndex);
    updateCurrentPosition();
}

function showRow(index) {
    const container = document.getElementById('dataContainer');
    const currentData = state.isFilterActive ? state.filteredData : state.data;
    const detailsDialog = document.getElementById('contactDetailsModal');
    if (detailsDialog.open) detailsDialog.close();
    const historyDialog = document.getElementById('leadHistoryModal');
    if (historyDialog.open && historyDialog.dataset.leadId !== currentData?.[index]?._id) historyDialog.close();
    if (!currentData || !currentData[index]) {
        container.style.display = 'none';
        return;
    }
    const row = currentData[index];

    let dateSent = row['Date Sent'] || row['Date'] || '';
    if (typeof dateSent === 'number') {
        const excelEpoch = new Date(1899, 11, 30);
        const jsDate = new Date(excelEpoch.getTime() + dateSent * 24 * 60 * 60 * 1000);
        dateSent = jsDate.toLocaleDateString();
    }

    const orderLabel = contactOrderLabel();
    container.style.display = 'block';
    container.innerHTML = `
    ${state.isFilterActive ? `<div style="background:var(--accent);color:white;padding:8px;border-radius:6px;margin-bottom:12px;text-align:center;">🔍 Filtered View${orderLabel ? ' · ' + orderLabel : ''}</div>` : ''}
    <div class="row-item"><span class="label">Name:</span><span class="contact-name">${escapeHtml(row.Name || '')}${hasContactDetails(row) ? `
        <button id="viewDetailsBtn" type="button" aria-haspopup="dialog" aria-controls="contactDetailsModal">
            <i data-feather="layers" aria-hidden="true"></i> More details
        </button>` : ''}</span></div>
    <div class="row-item"><span class="label">Phone:</span><span><a href="${phoneTelHref(row['Phone'] || '')}" id="phoneLink">Call: ${escapeHtml(row['Phone'] || '')}</a></span></div>
    <div class="row-item"><span class="label">Address:</span><span>${escapeHtml(row['Address'] || '')}</span></div>
    <div class="row-item"><span class="label">${dateSent ? 'Date Sent' : 'Appointment'}:</span><span>${escapeHtml(dateSent || row['Appointment date'] || '')}</span></div>
    <div class="row-item"><span class="label">Email or Second Phone:</span><span>${escapeHtml(row['Email or Second Phone'] || row.Email || '')}</span></div>
    <div class="row-item"><span class="label">Product:</span><span>${escapeHtml(row['Product'] || '')}</span></div>
    <div class="row-item"><span class="label">Prev. Status:</span><span>${escapeHtml(row['Prev. Status'] || '')}</span></div>
    <div class="row-item"><span class="label">Call Log:</span><span>${escapeHtml(row['Call Log'] || '')}</span></div>
    <div class="row-item"><span class="label">Comments:</span><span style="white-space: pre-wrap;">${escapeHtml(row.Comments ?? '')}</span></div>
    <hr>
    <div id="agent-actions">
        <div class="row-item">
          <span class="label">Disposition:</span>
          <select id="dispositionSelect">
            <option value="">Select...</option>
            <option value="NA">NA</option>
            <option value="Do Not Call">Do Not Call</option>
            <option value="ADP">ADP</option>
            <option value="WN">WN</option>
            <option value="VM">VM</option>
            <option value="Disconnected">Disconnected</option>
            <option value="ND/SD">ND/SD</option>
            <option value="FUTURE">FUTURE</option>
            <option value="KICKED">KICKED</option>
            <option value="NI">NI</option>
            <option value="HU">HU</option>
            <option value="Callback">Callback</option>
            <option value="DC" style="display:none;">DC</option>
            <option value="DNC" style="display:none;">DNC</option>
          </select>
        </div>
        <div id="callback-section" class="row-item" style="display: none;">
            <span class="label">Callback Date:</span>
            <div>
                <input type="date" id="callbackDate" class="form-input" style="margin-right: 8px; width: auto;">
                <input type="time" id="callbackTime" class="form-input" style="width: auto;">
            </div>
        </div>
        <div class="row-item">
          <span class="label">Language: <span style="color:var(--danger)">*</span></span>
          <div style="display:flex;gap:15px;">
            <label style="display:flex;align-items:center;gap:5px;cursor:pointer;">
              <input type="radio" name="language" value="English" id="languageEnglish">
              <span>English</span>
            </label>
            <label style="display:flex;align-items:center;gap:5px;cursor:pointer;">
              <input type="radio" name="language" value="Spanish" id="languageSpanish">
              <span>Spanish</span>
            </label>
            <label style="display:flex;align-items:center;gap:5px;cursor:pointer;">
              <input type="radio" name="language" value="Bilingual" id="languageBilingual">
              <span>Bilingual</span>
            </label>
          </div>
        </div>
        <div class="row-item"><span class="label">Notes:</span><textarea id="notesTextarea" class="form-input" rows="4" placeholder="Write your notes here...">${escapeHtml(row.notes || '')}</textarea></div>
        <div class="row-item"><span class="label">Timestamp:</span><span id="timestamp">${escapeHtml(row['Timestamp'] || '-')}</span></div>
    </div>
  `;

    document.getElementById('viewDetailsBtn')?.addEventListener('click', () => openContactDetails(row));
    const select = document.getElementById('dispositionSelect');
    let currentDispo = row['DISPOSITION'] || '';
    if (currentDispo === 'DC') currentDispo = 'Disconnected';
    if (currentDispo === 'DNC') currentDispo = 'Do Not Call';
    select.value = currentDispo;
    select.addEventListener('change', handleDispositionChange);

    const callbackSection = document.getElementById('callback-section');
    const specialDispositions = ['Callback', 'FUTURE', 'ND/SD'];

    if (specialDispositions.includes(row.DISPOSITION)) {
        callbackSection.style.display = 'grid';
        if (row.callback) {
            const [date, time] = row.callback.split('T');
            document.getElementById('callbackDate').value = date;
            document.getElementById('callbackTime').value = time.substring(0, 5);
        }
    } else {
        callbackSection.style.display = 'none';
    }

    // Pre-select language if saved
    if (row.language === 'English') {
        document.getElementById('languageEnglish').checked = true;
    } else if (row.language === 'Spanish') {
        document.getElementById('languageSpanish').checked = true;
    } else if (row.language === 'Bilingual') {
        document.getElementById('languageBilingual').checked = true;
    }

    if (window.feather) feather.replace();
}

function handleDispositionChange() {
    const select = document.getElementById('dispositionSelect');
    const callbackSection = document.getElementById('callback-section');
    const disposition = select.value;
    const specialDispositions = ['Callback', 'FUTURE', 'ND/SD'];

    if (specialDispositions.includes(disposition)) {
        callbackSection.style.display = 'grid';
    } else {
        callbackSection.style.display = 'none';
    }

    saveDisposition();

    if (!specialDispositions.includes(disposition)) {
        const autoNext = document.getElementById('autoNextCheckbox');
        if (autoNext && autoNext.checked) {
            // Validate language selection before auto-advancing
            const selectedLanguage = document.querySelector('input[name="language"]:checked');
            if (!selectedLanguage) {
                showToast('Please select a language (English or Spanish) before advancing', 'error');
                return;
            }

            const currentData = state.isFilterActive ? state.filteredData : state.data;
            if (state.currentIndex < currentData.length - 1) setTimeout(() => nextRow(), 300);
        }
    }
}

function saveDisposition() {
    const select = document.getElementById('dispositionSelect');
    if (!select) return;

    const currentData = state.isFilterActive ? state.filteredData : state.data;
    const entry = currentData[state.currentIndex];
    if (!entry) return;

    const originalIndex = entry._id;
    if (originalIndex === undefined) return;

    const disposition = select.value;
    const notes = document.getElementById('notesTextarea').value;
    const callbackDate = document.getElementById('callbackDate').value;
    const callbackTime = document.getElementById('callbackTime').value;
    const selectedLanguage = document.querySelector('input[name="language"]:checked');
    const language = selectedLanguage ? selectedLanguage.value : null;

    let callback = null;
    const specialDispositions = ['Callback', 'FUTURE', 'ND/SD'];

    if (specialDispositions.includes(disposition) && callbackDate && callbackTime) {
        callback = `${callbackDate}T${callbackTime}`;
    }

    const updatedRow = {
        DISPOSITION: disposition,
        Timestamp: new Date().toISOString(),
        notes: notes,
        callback: callback,
        language: language
    };

    Object.assign(state.data.find(d => d._id === originalIndex), updatedRow);

    document.getElementById('timestamp').textContent = updatedRow.Timestamp;

    const row = state.data.find(d => d._id === originalIndex);
    const key = `${row.Name || 'unknown'}_${row.Phone || 'unknown'}`;
    const histEntry = { key, name: row.Name || '(No name)', address: row.Address || '(No address)', phone: row.Phone || '(No phone)', disposition, timestamp: updatedRow.Timestamp, rowNumber: state.currentIndex + 1, currentSession: true };

    const exIdx = state.historyLog.findIndex(h => h.key === key);

    if (disposition) {
        if (exIdx !== -1) {
            const prevDisp = state.historyLog[exIdx].disposition;
            if (prevDisp !== disposition) {
                if (state.sessionDispositions[prevDisp]) state.sessionDispositions[prevDisp]--;
                state.sessionDispositions[disposition] = (state.sessionDispositions[disposition] || 0) + 1;
            }
        } else {
            state.sessionDispositions[disposition] = (state.sessionDispositions[disposition] || 0) + 1;
        }
    }

    if (exIdx !== -1) state.historyLog[exIdx] = histEntry;
    else state.historyLog.push(histEntry);

    const storageKey = `userData_${state.currentUser.id}`;
    const userData = JSON.parse(localStorage.getItem(storageKey) || '{}');
    if (userData.filters?.order) userData.filters.lastLeadId = originalIndex;
    userData.history = state.historyLog;
    userData.dispositions = state.sessionDispositions;
    localStorage.setItem(storageKey, JSON.stringify(userData));

    state.lastSavedIndex = state.currentIndex;
    updateHistory();
    updateCounters();
    updateStatsOnBackend();
    saveProgressOnBackend(state.currentIndex, updatedRow, originalIndex);

    if (disposition && !state.availableDispositions.includes(disposition)) {
        // If a new disposition appears, refresh all filters to ensure consistency
        extractFilterData();
    }

    if (state.isFilterActive) {
        const item = document.getElementById('filteredContactsList').children[state.currentIndex];
        const label = item?.querySelector('.contact-disposition');
        if (label) label.textContent = `🟦 ${disposition || 'No disposition'}`;
    }

    loadCallbacks();
}

async function updateStatsOnBackend() {
    try {
        await fetchWithAuth(`${CONFIG.API_BASE_URL}/agent/stats`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ stats: state.sessionDispositions })
        });
    } catch (err) {
        console.error('Error updating stats on backend:', err);
    }
}

async function saveProgressOnBackend(currentIndex, updatedRow, originalIndex) {
    try {
        await fetchWithAuth(`${CONFIG.API_BASE_URL}/agent/progress`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ currentIndex, updatedRow, originalIndex })
        });
    } catch (err) {
        console.error('Error saving progress on backend:', err);
    }
}

function nextRow() {
    // Validate language selection before advancing
    const selectedLanguage = document.querySelector('input[name="language"]:checked');
    if (!selectedLanguage) {
        showToast('Please select a language (English or Spanish) before advancing', 'error');
        return;
    }

    saveDisposition();
    const currentData = state.isFilterActive ? state.filteredData : state.data;
    if (state.currentIndex < currentData.length - 1) {
        state.currentIndex++;
        showRow(state.currentIndex);
        updateCurrentPosition();
        const autoCall = document.getElementById('autoCallCheckbox');
        if (autoCall && autoCall.checked) {
            setTimeout(() => {
                const link = document.getElementById('phoneLink');
                if (link) link.click();
            }, 500);
        }
    } else {
        showToast('End of list.');
    }
}

function prevRow() {
    saveDisposition();
    if (state.currentIndex > 0) {
        state.currentIndex--;
        showRow(state.currentIndex);
        updateCurrentPosition();
    } else {
        showToast('You are at the first row.');
    }
}

function goToRow() {
    const val = parseInt(document.getElementById('rowInput').value);
    const currentData = state.isFilterActive ? state.filteredData : state.data;
    if (isNaN(val) || val < 1 || val > currentData.length) {
        showToast(`Please enter a valid number between 1 and ${currentData.length}`);
        return;
    }
    saveDisposition();
    state.currentIndex = val - 1;
    showRow(state.currentIndex);
    updateCurrentPosition();
}

function updateCurrentPosition() {
    const el = document.getElementById('currentPosition');
    if (!el) return;
    const currentData = state.isFilterActive ? state.filteredData : state.data;
    el.textContent = `Contact ${currentData.length ? state.currentIndex + 1 : 0} of ${currentData.length}`;
}

function updateHistory() {
    const h = document.getElementById('history');
    if (!h) return;
    if (!state.historyLog.length) {
        h.innerHTML = 'No records yet.';
        return;
    }
    const sorted = [...state.historyLog].reverse();
    h.innerHTML = sorted.map(hc => `
    <div class="history-entry" style="${hc.currentSession ? 'border-left:3px solid var(--accent);padding-left:8px;background:rgba(59,130,246,0.06);' : ''}">
      <strong>${escapeHtml(hc.name)}</strong><br>${escapeHtml(hc.address)}<br>📞 ${escapeHtml(hc.phone)}<br>🟦 ${escapeHtml(hc.disposition)} <small>(${escapeHtml(hc.timestamp)})</small>${hc.rowNumber ? `<br><small style="color:var(--accent);">Row: ${hc.rowNumber}</small>` : ''}${hc.currentSession ? `<br><small style="color:var(--accent);">✓ Current session</small>` : ''}
    </div>`).join('');
    if (window.feather) feather.replace();
}

function updateCounters() {
    const c = document.getElementById('counters');
    if (!c) return;
    const noAnswerDispositions = ['NA', 'VM', 'DC', 'Disconnected'];
    let totalNoAnswer = 0;
    noAnswerDispositions.forEach(d => { if (state.sessionDispositions[d]) totalNoAnswer += state.sessionDispositions[d]; });
    const totalSession = Object.values(state.sessionDispositions).reduce((s, v) => s + (v || 0), 0);
    const noAnswerPercentage = totalSession > 0 ? ((totalNoAnswer / totalSession) * 100).toFixed(1) : 0;
    c.innerHTML = `
    <div class="percentage-container">
      <div class="counter-row"><span class="counter-label">No answer (NA, VM, Disconnected):</span><span class="counter-value">${noAnswerPercentage}%</span></div>
      <div class="counter-row"><span class="counter-label">Total in session:</span><span class="counter-value">${totalSession}</span></div>
      <div class="counter-row"><span class="counter-label">No answer:</span><span class="counter-value">${totalNoAnswer}</span></div>
    </div>`;
}

function loadCallbacks() {

    // I will just implement the fetch here.
    fetchCallbacks();
}

async function fetchCallbacks() {
    try {
        const resp = await fetchWithAuth(`${CONFIG.API_BASE_URL}/agent/callbacks`);
        if (!resp.ok) return;
        const callbacks = await resp.json();
        const list = document.getElementById('callbacksList');
        if (!list) return;

        if (!callbacks.length) {
            list.innerHTML = '<p style="text-align:center;color:var(--subtext);">No pending callbacks.</p>';
            return;
        }

        list.innerHTML = callbacks.map(cb => `
      <div class="history-entry" style="border-left: 3px solid var(--warning);">
        <div style="display:flex;justify-content:space-between;">
          <strong>${escapeHtml(cb.Name)}</strong>
          <small>${new Date(cb.callback).toLocaleString()}</small>
        </div>
        <div style="margin-top:4px;">📞 <a href="${phoneTelHref(cb.Phone)}">${escapeHtml(cb.Phone)}</a></div>
        ${cb.notes ? `<div style="margin-top:4px;font-style:italic;color:var(--subtext);">${escapeHtml(cb.notes)}</div>` : ''}
      </div>
    `).join('');
        if (window.feather) feather.replace();
    } catch (err) {
        console.error('Error loading callbacks:', err);
    }
}

async function exportCallbacks() {
    try {
        const resp = await fetchWithAuth(`${CONFIG.API_BASE_URL}/agent/callbacks`);
        if (!resp.ok) { showToast('Error exporting callbacks.'); return; }
        const callbacks = await resp.json();
        if (!callbacks.length) { showToast('No callbacks to export.'); return; }
        const dataToExport = callbacks.map(cb => ({ Name: cb.Name || '', Phone: cb.Phone || '', Callback: cb.callback ? new Date(cb.callback).toLocaleString() : '', Notes: cb.notes || '' }));
        if (window.XLSX) {
            const worksheet = XLSX.utils.json_to_sheet(dataToExport);
            const workbook = XLSX.utils.book_new();
            XLSX.utils.book_append_sheet(workbook, worksheet, "Callbacks");
            const fecha = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
            XLSX.writeFile(workbook, `callbacks_${fecha}.xlsx`);
        } else {
            showToast("XLSX library not loaded", "error");
        }
    } catch (err) { showToast('Connection error'); }
}

function exportSummaryTXT() {
    let text = state.isFilterActive ? 'DISPOSITION Summary (Filtered Contacts)\n\n' : 'DISPOSITION Summary (Current Session)\n\n';
    if (!Object.keys(state.sessionDispositions).length) {
        text += 'No dispositions recorded in this session.\n';
    } else {
        for (const [k, v] of Object.entries(state.sessionDispositions)) text += `${k}: ${v}\n`;
        const noAnswerDispositions = ['NA', 'VM', 'DC', 'Disconnected'];
        let totalNoAnswer = 0;
        noAnswerDispositions.forEach(d => { if (state.sessionDispositions[d]) totalNoAnswer += state.sessionDispositions[d]; });
        const totalSession = Object.values(state.sessionDispositions).reduce((s, v) => s + (v || 0), 0);
        const noAnswerPercentage = totalSession > 0 ? ((totalNoAnswer / totalSession) * 100).toFixed(1) : 0;
        text += `\nNo answer (NA, VM, Disconnected): ${totalNoAnswer} (${noAnswerPercentage}%)`;
        const nonContacts = ['NA', 'VM', 'DC', 'Disconnected'];
        let totalContacts = 0;
        Object.keys(state.sessionDispositions).forEach(d => { if (!nonContacts.includes(d)) totalContacts += state.sessionDispositions[d]; });
        text += `\nContacts: ${totalContacts}`;
        if (state.isFilterActive) {
            const filterInfo = contactFilterSummary();

            text += `\n\n--- FILTER APPLIED ---\n${filterInfo.join('\n')}\nContacts shown: ${state.filteredData.length} of ${state.data.length}`;
        }
    }
    const contentEl = document.getElementById('exportSummaryContent');
    contentEl.textContent = text;
    document.getElementById('exportSummaryModal').style.display = 'flex';
}

function clearDispositionData() {
    if (!confirm('Are you sure you want to delete all saved disposition data?')) return;
    state.sessionDispositions = {};
    const userData = JSON.parse(localStorage.getItem(`userData_${state.currentUser.id}`) || '{}');
    userData.dispositions = {};
    localStorage.setItem(`userData_${state.currentUser.id}`, JSON.stringify(userData));
    updateCounters();
    showToast('Disposition data cleared successfully.');
}

function clearHistory() {
    if (!confirm('Are you sure you want to clear the history?')) return;
    state.historyLog = [];
    const userData = JSON.parse(localStorage.getItem(`userData_${state.currentUser.id}`) || '{}');
    userData.history = [];
    localStorage.setItem(`userData_${state.currentUser.id}`, JSON.stringify(userData));
    updateHistory();
}

function toggleCallbacksPanel() {
    const rightPanel = document.getElementById('rightPanel');
    rightPanel.style.display = 'flex'; // Ensure the panel is visible

    const callbacksList = rightPanel.querySelector('#callbacksList')
    const callbacksSection = callbacksList ? callbacksList.parentElement : null;
    const filterDispositionSection = rightPanel.querySelector('.filter-section'); // This gets the first one
    const filteredContactsList = rightPanel.querySelector('#filteredContactsList');
    const filterContactsSection = filteredContactsList ? filteredContactsList.parentElement : null;

    if (!callbacksSection || !filterDispositionSection || !filterContactsSection) return;

    const isCallbacksVisible = callbacksSection.style.display !== 'none';

    if (isCallbacksVisible && filterDispositionSection.style.display === 'none') {
        // Callbacks are visible, filters are hidden. Show filters, hide callbacks.
        callbacksSection.style.display = 'none';
        filterDispositionSection.style.display = 'block';
        filterContactsSection.style.display = 'block';
    } else {
        // Filters are visible, callbacks are hidden (or all are visible). Show callbacks, hide filters.
        callbacksSection.style.display = 'block';
        filterDispositionSection.style.display = 'none';
        filterContactsSection.style.display = 'none';
    }
}

// ==========================================
// FLOATING DIALER (Off-List Calls)
// ==========================================

let lastManualDisposition = null;

function initializeDialer() {
    const fab = document.getElementById('dialerFab');
    const pinBtn = document.getElementById('dialerPinBtn');
    const minBtn = document.getElementById('dialerMinBtn');
    const callBtn = document.getElementById('dialerCallBtn');
    const saveBtn = document.getElementById('dialerSaveBtn');
    const undoBtn = document.getElementById('dialerUndoBtn');
    const toggleBtn = document.getElementById('toggleDialerBtn');
    const phoneInput = document.getElementById('dialerPhone');

    if (fab) fab.addEventListener('click', toggleDialer);
    if (toggleBtn) toggleBtn.addEventListener('click', toggleDialer);
    if (pinBtn) pinBtn.addEventListener('click', pinDialer);
    if (minBtn) minBtn.addEventListener('click', minimizeDialer);
    if (callBtn) callBtn.addEventListener('click', dialManualCall);
    if (saveBtn) saveBtn.addEventListener('click', saveManualCall);
    if (undoBtn) undoBtn.addEventListener('click', undoManualCall);

    // Auto-save when disposition is selected
    const dispoSelect = document.getElementById('dialerDisposition');
    if (dispoSelect) dispoSelect.addEventListener('change', () => {
        if (dispoSelect.value && document.getElementById('dialerPhone').value.trim()) {
            saveManualCall();
        }
    });

    // Auto-call on paste
    if (phoneInput) {
        phoneInput.addEventListener('paste', (e) => {
            setTimeout(() => {
                const autoCall = document.getElementById('dialerAutoCall');
                if (autoCall && autoCall.checked && phoneInput.value.trim()) {
                    dialManualCall();
                }
            }, 100); // Small delay to let paste complete
        });
    }
}

function toggleDialer() {
    const dialer = document.getElementById('floatingDialer');
    if (!dialer) return;
    dialer.classList.toggle('minimized');
    if (typeof feather !== 'undefined') feather.replace();
}

function minimizeDialer() {
    const dialer = document.getElementById('floatingDialer');
    if (!dialer) return;
    dialer.classList.add('minimized');
}

function pinDialer() {
    // Open as a separate popup window
    const w = 380, h = 520;
    const left = window.screen.width - w - 40;
    const top = 40;
    window.open(
        '/dialer-popup',
        'QuickDialer',
        `width=${w},height=${h},left=${left},top=${top},resizable=yes,scrollbars=no,toolbar=no,menubar=no,location=no,status=no`
    );
}

function dialManualCall() {
    const phoneInput = document.getElementById('dialerPhone');
    if (!phoneInput || !phoneInput.value.trim()) {
        showToast('Enter a phone number first', 'error');
        return;
    }
    const digits = phoneInput.value.trim().replace(/[^+0-9]/g, '');
    window.location.href = `tel:${encodeURIComponent(digits)}`;
}

function updateDialerUndoButton() {
    const undoBtn = document.getElementById('dialerUndoBtn');
    if (!undoBtn) return;
    if (lastManualDisposition) {
        undoBtn.style.display = 'flex';
        undoBtn.innerHTML = '<i data-feather="rotate-ccw"></i> Undo Last (' + lastManualDisposition + ')';
        if (typeof feather !== 'undefined') feather.replace();
    } else {
        undoBtn.style.display = 'none';
    }
}

async function saveManualCall() {
    const phone = document.getElementById('dialerPhone').value.trim();
    const disposition = document.getElementById('dialerDisposition').value;

    if (!phone) { showToast('Enter a phone number', 'error'); return; }
    if (!disposition) { showToast('Select a disposition', 'error'); return; }

    try {
        const res = await fetchWithAuth(`${CONFIG.API_BASE_URL}/agent/manual-call`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ phone, disposition })
        });
        const data = await res.json();
        if (data.success) {
            showToast('Manual call saved!', 'success');
            lastManualDisposition = disposition;
            updateDialerUndoButton();
            // Clear form
            document.getElementById('dialerPhone').value = '';
            document.getElementById('dialerDisposition').value = '';
        } else {
            showToast(data.error || 'Error saving call', 'error');
        }
    } catch (err) {
        console.error('Error saving manual call:', err);
        showToast('Error saving manual call', 'error');
    }
}

async function undoManualCall() {
    if (!lastManualDisposition) return;

    try {
        const res = await fetchWithAuth(`${CONFIG.API_BASE_URL}/agent/manual-call/last`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ disposition: lastManualDisposition })
        });
        const data = await res.json();
        if (data.success) {
            showToast('Last disposition (' + lastManualDisposition + ') removed!', 'success');
            lastManualDisposition = null;
            updateDialerUndoButton();
        } else {
            showToast(data.error || 'Error undoing disposition', 'error');
        }
    } catch (err) {
        console.error('Error undoing manual call:', err);
        showToast('Error undoing disposition', 'error');
    }
}

// Global exports
window.goToFilteredContact = goToFilteredContact; 
