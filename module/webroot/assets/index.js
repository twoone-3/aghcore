(function () {
    let It = null, rr = 0;
    const ii = "/data/adb/aghcore";
    const debugLogPath = ii + "/logs/debug-report.txt";
    const aghctl = ii + "/bin/aghctl";
    const testsDir = ii + "/tests";

    if (typeof ksu < "u" && typeof ksu.exec == "function") { It = ksu; }
    else if (typeof ap < "u" && typeof ap.exec == "function") { It = ap; }

    function exec(cmd, env, timeoutMs = 30000) {
        return new Promise((resolve) => {
            if (!It) { resolve({ e: -1, s: "", r: "" }); return; }
            const cb = "_mc" + rr++;
            let settled = false;
            let timer = null;
            window[cb] = (code, out, err) => {
                if (settled) return;
                settled = true;
                if (timer !== null) clearTimeout(timer);
                delete window[cb];
                resolve({
                    e: code || 0,
                    s: (out || "").replace(/\r/g, ""),
                    r: (err || "").replace(/\r/g, "")
                });
            };
            try {
                It.exec(cmd, env ? JSON.stringify({ env }) : "{}", cb);
            } catch (err) {
                if (!settled) {
                    settled = true;
                    delete window[cb];
                    resolve({ e: -1, s: "", r: String(err || "exec failed") });
                }
                return;
            }
            if (!settled) {
                timer = setTimeout(() => {
                    if (settled) return;
                    settled = true;
                    delete window[cb];
                    resolve({ e: -1, s: "", r: "command timeout" });
                }, timeoutMs > 0 ? timeoutMs : 30000);
            }
        });
    }

    const $ = id => document.getElementById(id);
    const t = (key) => window.i18n?.t(key) || key;
    let currentStatus = "checking";
    let configErrorActive = false;
    let actionBusy = false;
    let refreshBusy = false;
    let currentTab = "settings";
    let configDirty = false;
    const elements = {
        statusText: $('status-text'),
        statusContainer: $('status-container'),
        pidBadge: $('pid-badge'),
        toggle: $('btn-toggle'),
        actionOutput: $('action-output'),
        logContent: $('log-content'),
        fields: {
            'module.enable_iptables': $('conf-enable_iptables'),
            'module.redir_port': $('conf-redir_port'),
            'module.run_user': $('conf-run_user'),
            'module.run_group': $('conf-run_group'),
            'module.ignore_uid_list': $('conf-ignore_uid_list'),
            'aghcore.upstreams': $('conf-upstreams'),
            'aghcore.upstream_mode': $('conf-upstream_mode'),
            'aghcore.bootstrap': $('conf-bootstrap'),
            'aghcore.block_mode': $('conf-block_mode'),
            'aghcore.rules': $('conf-rules'),
            'aghcore.cache': $('conf-cache'),
            'aghcore.timeout': $('conf-timeout'),
            'aghcore.cache_optimistic': $('conf-cache_optimistic'),
            'aghcore.query_log': $('conf-query_log'),
            'aghcore.filter_interval': $('conf-filter_interval')
        },
        filterList: $('filter-list'),
        addFilter: $('btn-add-filter'),
        statsCard: $('core-stats'),
        aghcoreCard: $('aghcore-settings'),
        queryLogButton: document.querySelector('[data-log="query"]')
    };

    for (const k in elements.fields) {
        const el = elements.fields[k];
        if (!el) continue;
        el.addEventListener('input', () => { configDirty = true; });
        el.addEventListener('change', () => { configDirty = true; });
    }

    function getConfigValue(conf, path) {
        return path.split('.').reduce((value, key) => (value == null ? undefined : value[key]), conf);
    }

    let filterItems = [];
    let editingFilterIndex = -1;

    function normalizeFilter(filter) {
        return {
            name: String(filter && filter.name || ''),
            url: String(filter && filter.url || ''),
            enabled: !filter || filter.enabled !== false,
            interval: Math.max(0, Math.trunc(Number(filter && filter.interval) || 0))
        };
    }

    function openFilterDialog(index) {
        const dialog = $('filter-dialog');
        const form = $('filter-form');
        if (!dialog || !form) return;
        const item = index >= 0 && index < filterItems.length
            ? filterItems[index]
            : { name: '', url: '', enabled: true, interval: 0 };
        editingFilterIndex = index >= 0 ? index : -1;
        $('filter-dialog-title').textContent = t(index >= 0 ? 'aghcore.filter_edit_title' : 'aghcore.filter_add');
        $('filter-edit-name').value = item.name;
        $('filter-edit-url').value = item.url;
        $('filter-edit-interval').value = item.interval > 0 ? String(item.interval) : '';
        $('filter-edit-enabled').checked = item.enabled !== false;
        if (dialog.open) dialog.close();
        dialog.showModal();
        setTimeout(() => $('filter-edit-name') && $('filter-edit-name').focus(), 0);
    }

    function renderFilters(filters) {
        if (!elements.filterList) return;
        filterItems = (filters || []).map(normalizeFilter);
        renderFilterTable();
    }

    function renderFilterTable() {
        if (!elements.filterList) return;
        elements.filterList.replaceChildren();
        if (!filterItems.length) {
            const emptyRow = document.createElement('tr');
            const cell = document.createElement('td');
            cell.colSpan = 5;
            cell.className = 'filter-empty';
            cell.textContent = t('aghcore.filter_empty');
            emptyRow.appendChild(cell);
            elements.filterList.appendChild(emptyRow);
            return;
        }
        filterItems.forEach((item, index) => {
            const row = document.createElement('tr');

            const enabledCell = document.createElement('td');
            enabledCell.className = 'filter-enabled-cell';
            const enabled = document.createElement('input');
            enabled.type = 'checkbox';
            enabled.className = 'checkbox';
            enabled.checked = item.enabled !== false;
            enabled.title = t('aghcore.filter_enabled');
            enabled.onchange = () => {
                item.enabled = enabled.checked;
                configDirty = true;
            };
            enabledCell.appendChild(enabled);

            const nameCell = document.createElement('td');
            nameCell.className = 'filter-name-cell';
            nameCell.textContent = item.name || '-';

            const urlCell = document.createElement('td');
            urlCell.className = 'filter-url-cell';
            urlCell.textContent = item.url || '-';
            urlCell.title = item.url || '';

            const intervalCell = document.createElement('td');
            intervalCell.className = 'filter-interval-cell';
            intervalCell.textContent = item.interval > 0
                ? String(item.interval)
                : t('aghcore.filter_interval_placeholder');

            const actionsCell = document.createElement('td');
            actionsCell.className = 'filter-actions-cell';
            const edit = document.createElement('button');
            edit.type = 'button';
            edit.className = 'btn btn-secondary filter-icon-btn';
            edit.title = t('aghcore.filter_edit');
            edit.setAttribute('aria-label', t('aghcore.filter_edit'));
            edit.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04a1 1 0 0 0 0-1.41l-2.34-2.34a1 1 0 0 0-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z"/></svg>';
            edit.onclick = () => openFilterDialog(index);
            const remove = document.createElement('button');
            remove.type = 'button';
            remove.className = 'btn btn-danger filter-icon-btn';
            remove.title = t('aghcore.filter_delete');
            remove.setAttribute('aria-label', t('aghcore.filter_delete'));
            remove.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></svg>';
            remove.onclick = () => {
                if (!window.confirm(t('aghcore.filter_confirm_delete').replace('{name}', item.name || ''))) return;
                filterItems.splice(index, 1);
                configDirty = true;
                renderFilterTable();
            };
            actionsCell.append(edit, remove);

            row.append(enabledCell, nameCell, urlCell, intervalCell, actionsCell);
            elements.filterList.appendChild(row);
        });
    }

    function collectFilters() {
        return filterItems.map(normalizeFilter);
    }

    function filtersJson(filters) {
        return JSON.stringify(filters.map(filter => ({
            name: filter.name,
            url: filter.url,
            enabled: filter.enabled !== false,
            interval: Math.max(0, Math.trunc(Number(filter.interval) || 0))
        })));
    }

    if (elements.addFilter) {
        elements.addFilter.onclick = () => openFilterDialog(-1);
    }

    if ($('filter-form')) {
        $('filter-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const name = $('filter-edit-name').value.trim();
            const url = $('filter-edit-url').value.trim();
            const intervalText = $('filter-edit-interval').value.trim();
            const item = normalizeFilter({
                name,
                url,
                enabled: $('filter-edit-enabled').checked,
                interval: intervalText ? Number(intervalText) : 0
            });
            if (!item.name || !item.url) {
                showToast(t('toast.save_failed'));
                return;
            }
            if (editingFilterIndex >= 0 && editingFilterIndex < filterItems.length) {
                filterItems[editingFilterIndex] = item;
            } else {
                filterItems.push(item);
            }
            const dialog = $('filter-dialog');
            if (dialog && dialog.open) dialog.close();
            configDirty = true;
            renderFilterTable();
        });
        $('filter-edit-cancel').onclick = () => {
            const dialog = $('filter-dialog');
            if (dialog && dialog.open) dialog.close();
        };
    }

    function updateAghcoreView(data) {
        const isAghcore = data.core === 'aghcore';
        if (elements.aghcoreCard) elements.aghcoreCard.classList.toggle('hidden', !isAghcore);
        if (elements.queryLogButton) elements.queryLogButton.classList.toggle('hidden', !isAghcore);

        const card = elements.statsCard;
        if (!card) return;
        const stats = data.stats;
        if (isAghcore && stats && typeof stats === 'object') {
            card.classList.remove('hidden');
            $('stat-total').textContent = stats.total ?? 0;
            $('stat-blocked').textContent = stats.blocked ?? 0;
            $('stat-cached').textContent = stats.cached ?? 0;
            $('stat-forwarded').textContent = stats.forwarded ?? 0;
            $('stat-failed').textContent = stats.failed ?? 0;
            $('stat-cache-entries').textContent = stats.cache_entries ?? 0;
        } else {
            card.classList.add('hidden');
        }
    }

    function showToast(msg) {
        const t = document.createElement('div');
        t.className = 'toast';
        t.textContent = msg;
        $('toast-container').appendChild(t);
        setTimeout(() => t.remove(), 3000);
    }

    // Quote one argument for the root shell used by ksu.exec / ap.exec.
    function shQuote(value) {
        return "'" + String(value).replace(/'/g, "'\\''") + "'";
    }

    function escapeHtml(value) {
        return String(value).replace(/[&<>"']/g, (ch) => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        })[ch]);
    }

    function setToggleState(isRunning) {
        const b = elements.toggle;
        b.classList.remove('btn-secondary');
        b.classList.toggle('btn-primary', !isRunning);
        b.classList.toggle('btn-danger', isRunning);
        b.textContent = t(isRunning ? 'button.stop' : 'button.start');
        b.disabled = actionBusy;
    }

    function showActionOutput(text) {
        const box = elements.actionOutput;
        box.classList.remove('hidden');
        box.textContent = text;
        box.scrollTop = box.scrollHeight;
    }

    async function refresh() {
        if (refreshBusy || actionBusy) return;
        refreshBusy = true;
        try {
            const res = await exec(`${aghctl} status --json 2>/dev/null`);
            let data = null;
            try {
                data = JSON.parse((res.s || "").trim() || "{}");
            } catch (err) {
                data = null;
            }

            // aghctl missing or output broken: keep the UI in a safe state.
            if (!data || typeof data.running !== "boolean") {
                window._loaded = false;
                configErrorActive = false;
                currentStatus = "stopped";
                document.body.className = "stopped";
                elements.statusText.textContent = t("status.stopped");
                elements.pidBadge.classList.add("hidden");
                setToggleState(false);
                return;
            }

            const isRunning = data.running;
            const configError = typeof data.config_error === "string" && data.config_error;
            configErrorActive = !!configError;
            currentStatus = isRunning ? "running" : "stopped";
            document.body.className = currentStatus;
            elements.statusText.textContent = configError
                ? t("status.config_error")
                : t(`status.${currentStatus}`);
            if (isRunning) {
                elements.pidBadge.textContent = "PID: " + data.pid;
                elements.pidBadge.classList.remove("hidden");
            } else {
                elements.pidBadge.classList.add("hidden");
            }

            if (configError) {
                window._loaded = false;
            } else if (!window._loaded || !configDirty) {
                const conf = data.config || {};
                for (let k in elements.fields) {
                    const el = elements.fields[k];
                    const value = getConfigValue(conf, k);
                    if (el.type === 'checkbox') {
                        el.checked = value === true;
                    } else if (Array.isArray(value)) {
                        el.value = value.join(el.tagName === 'TEXTAREA' ? '\n' : ' ');
                    } else {
                        el.value = value == null ? "" : String(value);
                    }
                }
                renderFilters((conf.aghcore && conf.aghcore.filters) || []);
                window._loaded = true;
            }

            const saveButton = $('btn-save');
            if (saveButton) saveButton.disabled = actionBusy || !!configError || !window._loaded;
            updateAghcoreView(data);
            setToggleState(isRunning);
        } finally {
            refreshBusy = false;
        }
    }

    async function runAction(action) {
        if (actionBusy) return;
        actionBusy = true;

        const label = t(action === 'start' ? 'button.starting' : 'button.stopping');
        const header = `$ aghctl ${action}`;
        elements.toggle.disabled = true;
        elements.toggle.textContent = label;
        elements.statusText.textContent = label;
        showActionOutput(header + "\n");

        try {
            const res = await exec(`${aghctl} ${action}`, null, 180000);
            let out = (res.s + res.r).trim();
            if (!out) out = t('action.no_output');
            if (res.e !== 0) {
                out = `[${t('action.exit_code')} ${res.e}]\n` + out;
                showToast(t('action.failed'));
            }
            showActionOutput(header + "\n" + out);
        } finally {
            actionBusy = false;
            await refresh();
            setToggleState(currentStatus === 'running');
        }
    }

    elements.toggle.onclick = () => {
        runAction(currentStatus === 'running' ? 'stop' : 'start');
    };

    $('btn-save').onclick = async () => {
        if (actionBusy || !window._loaded) return;
        actionBusy = true;
        $('btn-save').disabled = true;
        const patch = {};
        for (let k in elements.fields) {
            const el = elements.fields[k];
            if (el.closest('.hidden')) continue;
            patch[k] = el.type === 'checkbox'
                ? el.checked
                : String(el.value);
        }
        if (elements.filterList && !elements.filterList.closest('.hidden')) {
            patch["aghcore.filters"] = JSON.stringify(collectFilters());
        }

        // One process validates and rewrites agh.json atomically.
        let saved = false;
        try {
            const res = await exec(`${aghctl} config set --json ${shQuote(JSON.stringify(patch))}`, null, 60000);
            saved = res.e === 0;
            showToast(saved ? t("toast.saved") : t("toast.save_failed"));
            if (saved) configDirty = false;
        } finally {
            actionBusy = false;
            $('btn-save').disabled = false;
        }
        if (saved) await refresh();
    };


    document.querySelectorAll('[data-tab]').forEach(b => {
        b.onclick = () => {
            const tab = b.dataset.tab;
            currentTab = tab;

            document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
            document.querySelectorAll(`[data-tab="${tab}"]`).forEach(el => el.classList.add('active'));
            document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
            $('tab-' + tab).classList.add('active');


            if (tab === 'logs') loadLog();
            if (tab === 'history') loadHistory(0);
        };
    });

    let logType = 'core';
    async function loadLog() {
        elements.logContent.textContent = t("toast.loading");
        const res = await exec(`${aghctl} logs ${logType} 100 2>/dev/null`);
        if (!res.s) {
            elements.logContent.textContent = t("toast.no_logs");
            return;
        }

        // Apply simple highlighting
        const lines = res.s.split('\n').map(line => {
            if (!line.trim()) return "";
            if (logType === 'query' && line.trim().startsWith('{')) {
                try {
                    const record = JSON.parse(line);
                    const parts = [
                        record.time, record.status, record.action, record.qtype, record.qname,
                        record.client, record.rule, record.rule_source, record.upstream, record.detail
                    ].filter(Boolean);
                    line = parts.join(' ');
                } catch (err) {
                    // Keep non-JSON lines as-is.
                }
            }
            // Escape log text first; the highlight spans below are ours.
            line = escapeHtml(line);
            // Highlight Timestamps
            line = line.replace(/^(\d{4}[-/]\d{2}[-/]\d{2}\s\d{2}:\d{2}:\d{2}(\.\d+)?)/, '<span style="color:#888">$1</span>');
            // Highlight Levels
            line = line.replace(/\[(info|INFO|debug|DEBUG)\]/, '[<span style="color:#4CAF50">$1</span>]');
            line = line.replace(/\[(warn|WARN|warning|WARNING)\]/, '[<span style="color:#FFC107">$1</span>]');
            line = line.replace(/\[(error|ERROR|fatal|FATAL)\]/, '[<span style="color:#F44336">$1</span>]');
            // Status icons in the control log
            line = line.replace(/(🟢|🔴|🧹|LOG)/g, '<span style="filter:drop-shadow(0 0 2px rgba(255,255,255,0.3))">$1</span>');
            return `<div>${line}</div>`;
        });

        elements.logContent.innerHTML = lines.join('');
        elements.logContent.scrollTop = elements.logContent.scrollHeight;
    }

    document.querySelectorAll('[data-log]').forEach(b => {
        b.onclick = () => {
            document.querySelectorAll('[data-log]').forEach(el => el.classList.remove('active'));
            b.classList.add('active');
            logType = b.dataset.log;
            loadLog();
        };
    });

    $('btn-refresh-log').onclick = loadLog;

    const historyState = {
        items: [],
        total: 0,
        offset: 0,
        limit: 50,
        selectedKey: '',
        selectedItem: null,
        busy: false
    };

    function historyItemKey(item) {
        return [item.ts, item.client, item.qname, item.qtype, item.action].join('|');
    }

    function historyCell(text, className) {
        const cell = document.createElement('td');
        if (className) cell.className = className;
        cell.textContent = text === undefined || text === null || text === '' ? '-' : String(text);
        return cell;
    }

    function historyMessageRow(text) {
        const row = document.createElement('tr');
        const cell = document.createElement('td');
        cell.colSpan = 8;
        cell.className = 'history-empty';
        cell.textContent = text;
        row.appendChild(cell);
        return row;
    }

    function historyRow(item) {
        const row = document.createElement('tr');
        row.className = 'history-row';
        row.tabIndex = 0;
        row.dataset.key = historyItemKey(item);
        const selected = historyItemKey(item) === historyState.selectedKey;
        if (selected) row.classList.add('selected');
        row.setAttribute('aria-selected', selected ? 'true' : 'false');

        row.appendChild(historyCell(item.time, 'history-cell-nowrap history-cell-muted'));
        row.appendChild(historyCell(item.qname || '<root>', 'history-cell-domain'));
        row.appendChild(historyCell(item.qtype, 'history-cell-nowrap'));
        row.appendChild(historyCell(item.client, 'history-cell-mono'));

        const statusCell = document.createElement('td');
        statusCell.className = 'history-cell-nowrap';
        const badge = document.createElement('span');
        badge.className = 'history-badge history-badge-' + (item.status || 'unknown');
        badge.textContent = t('history.' + (item.status || 'failed'));
        statusCell.appendChild(badge);
        if (item.action) {
            const action = document.createElement('span');
            action.className = 'history-cell-sub';
            action.textContent = item.action;
            statusCell.appendChild(action);
        }
        row.appendChild(statusCell);

        const ruleCell = document.createElement('td');
        if (item.rule) {
            ruleCell.className = 'history-cell-mono';
            ruleCell.textContent = item.rule;
            if (item.rule_source) {
                const source = document.createElement('span');
                source.className = 'history-cell-sub';
                source.textContent = item.rule_source;
                ruleCell.appendChild(source);
            }
        } else {
            ruleCell.className = 'history-cell-muted';
            ruleCell.textContent = '-';
        }
        row.appendChild(ruleCell);

        row.appendChild(historyCell(item.upstream, item.upstream ? 'history-cell-mono' : 'history-cell-muted'));

        const duration = typeof item.duration_ms === 'number' && item.duration_ms >= 0
            ? item.duration_ms + ' ms'
            : '-';
        row.appendChild(historyCell(duration, 'history-cell-nowrap history-cell-muted'));

        row.onclick = () => selectHistoryItem(item);
        row.onkeydown = (event) => {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                selectHistoryItem(item);
            }
        };
        return row;
    }

    function renderHistory() {
        const list = $('history-list');
        const summary = $('history-summary');
        const page = $('history-page');
        if (!list) return;
        list.replaceChildren();

        const total = historyState.total;
        const from = total > 0 ? historyState.offset + 1 : 0;
        const to = Math.min(historyState.offset + historyState.items.length, total);
        if (summary) {
            summary.textContent = t('history.summary')
                .replace('{total}', String(total))
                .replace('{from}', String(from))
                .replace('{to}', String(to));
        }
        if (page) page.textContent = from + '-' + to + ' / ' + total;

        if (!historyState.items.length) {
            list.appendChild(historyMessageRow(t('history.empty')));
        } else {
            for (const item of historyState.items) list.appendChild(historyRow(item));
        }

        const prev = $('btn-history-prev');
        const next = $('btn-history-next');
        if (prev) prev.disabled = historyState.offset <= 0;
        if (next) next.disabled = historyState.offset + historyState.limit >= total;
    }

    function historyField(container, labelKey, value) {
        if (value === undefined || value === null || value === '') return;
        const row = document.createElement('div');
        row.className = 'kv-row history-kv';
        const label = document.createElement('span');
        label.textContent = t(labelKey);
        const strong = document.createElement('strong');
        strong.textContent = String(value);
        row.append(label, strong);
        container.appendChild(row);
    }

    function renderHistoryDetail(item) {
        const detail = $('history-detail');
        if (!detail) return;
        detail.replaceChildren();
        if (!item) {
            detail.classList.add('hidden');
            return;
        }
        detail.classList.remove('hidden');

        const title = document.createElement('div');
        title.className = 'history-detail-title';
        title.textContent = item.qname || '<root>';
        detail.appendChild(title);

        historyField(detail, 'history.time', item.time);
        historyField(detail, 'history.qname', item.qname);
        historyField(detail, 'history.qtype', item.qtype);
        historyField(detail, 'history.status_label', t('history.' + (item.status || 'failed')));
        historyField(detail, 'history.action', item.action);
        historyField(detail, 'history.client', item.client);
        if (item.rule) {
            historyField(detail, 'history.rule', item.rule);
            historyField(detail, 'history.rule_source', item.rule_source);
        }
        historyField(detail, 'history.upstream', item.upstream);
        historyField(detail, 'history.detail', item.detail);
        if (typeof item.duration_ms === 'number' && item.duration_ms >= 0) {
            historyField(detail, 'history.duration', item.duration_ms + ' ms');
        }

        if (!item.qname || item.qname === '<root>' || item.status === 'failed' || item.status === 'refused') return;

        const isBlocked = item.status === 'blocked';
        const isAllowed = item.status === 'allowed';
        if (!isBlocked && !isAllowed) return;

        const explicitAllow = typeof item.rule === 'string' && item.rule.startsWith('@@');
        if (isAllowed && explicitAllow && item.rule_important) {
            const warn = document.createElement('div');
            warn.className = 'history-note history-note-warn';
            warn.textContent = t('history.cannot_override');
            detail.appendChild(warn);
            return;
        }

        const kind = isBlocked ? 'allow' : 'block';
        const important = isBlocked ? item.rule_important === true : explicitAllow;
        const rule = (kind === 'allow' ? '@@||' : '||') + item.qname + '^' + (important ? '$important' : '');

        const note = document.createElement('div');
        note.className = 'history-note';
        note.textContent = t('history.rule_text').replace('{rule}', rule);
        detail.appendChild(note);

        const actions = document.createElement('div');
        actions.className = 'btn-row';
        const button = document.createElement('button');
        button.type = 'button';
        button.className = isBlocked ? 'btn btn-primary btn-sm' : 'btn btn-danger btn-sm';
        button.textContent = t(isBlocked ? 'history.allow_btn' : 'history.block_btn');
        button.onclick = () => addHistoryRule(kind, item.qname, important, button);
        actions.appendChild(button);
        detail.appendChild(actions);
    }

    function selectHistoryItem(item) {
        historyState.selectedItem = item;
        historyState.selectedKey = historyItemKey(item);
        const list = $('history-list');
        if (list) {
            for (const row of list.children) {
                if (!row.dataset || row.dataset.key === undefined) continue;
                const selected = row.dataset.key === historyState.selectedKey;
                row.classList.toggle('selected', selected);
                row.setAttribute('aria-selected', selected ? 'true' : 'false');
            }
        }
        renderHistoryDetail(item);
        const detail = $('history-detail');
        if (detail && detail.scrollIntoView) {
            detail.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        }
    }

    async function addHistoryRule(kind, domain, important, button) {
        if (button) button.disabled = true;
        const suffix = important ? ' --important' : '';
        const res = await exec(`${aghctl} rule add ${kind} ${shQuote(domain)}${suffix} 2>&1`);
        const out = ((res.s || '') + (res.r || '')).trim();
        showActionOutput(`$ aghctl rule add ${kind} ${domain}${suffix}\n${out || t('action.no_output')}`);
        showToast(res.e === 0 ? t('toast.rule_added') : t('toast.rule_failed'));
        if (button && button.isConnected) button.disabled = false;
        await loadHistory(historyState.offset);
    }

    async function loadHistory(offset) {
        if (historyState.busy) return;
        const list = $('history-list');
        if (!list) return;
        historyState.busy = true;
        const search = $('history-search') ? $('history-search').value.trim() : '';
        const status = $('history-status') ? $('history-status').value : '';
        const type = $('history-type') ? $('history-type').value : '';
        const nextOffset = Math.max(0, Number(offset) || 0);
        list.replaceChildren(historyMessageRow(t('toast.loading')));
        try {
            const res = await exec(
                `${aghctl} history --json --search ${shQuote(search)} --status ${shQuote(status)}` +
                ` --type ${shQuote(type)} --offset ${nextOffset} --limit ${historyState.limit} 2>/dev/null`,
                null, 60000
            );
            let data = null;
            try {
                data = JSON.parse((res.s || '').trim() || '{}');
            } catch (err) {
                data = null;
            }
            if (!data || !Array.isArray(data.items)) {
                historyState.items = [];
                historyState.total = 0;
                historyState.offset = nextOffset;
                renderHistory();
                return;
            }
            historyState.items = data.items;
            historyState.total = Number(data.total) || 0;
            historyState.offset = Number(data.offset) || nextOffset;
            renderHistory();
            if (historyState.selectedItem) {
                const fresh = historyState.items.find(it => historyItemKey(it) === historyState.selectedKey);
                historyState.selectedItem = fresh || null;
                renderHistoryDetail(fresh || null);
            }
        } finally {
            historyState.busy = false;
        }
    }

    if ($('btn-history-search')) $('btn-history-search').onclick = () => loadHistory(0);
    if ($('btn-history-refresh')) $('btn-history-refresh').onclick = () => loadHistory(historyState.offset);
    if ($('btn-history-prev')) $('btn-history-prev').onclick = () => loadHistory(Math.max(0, historyState.offset - historyState.limit));
    if ($('btn-history-next')) $('btn-history-next').onclick = () => loadHistory(historyState.offset + historyState.limit);
    if ($('history-search')) $('history-search').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
            e.preventDefault();
            loadHistory(0);
        }
    });
    if ($('history-status')) $('history-status').addEventListener('change', () => loadHistory(0));
    if ($('history-type')) $('history-type').addEventListener('change', () => loadHistory(0));

    function showTestOutput(text) {
        const box = $('test-output');
        if (!box) return;
        box.classList.remove('hidden');
        box.textContent = text;
        box.scrollTop = box.scrollHeight;
    }

    async function runTestScript(name, timeoutMs) {
        const path = `${testsDir}/${name}`;
        showToast(t("toast.running_test"));
        showTestOutput(`$ sh ${path}\n${t("toast.loading")}`);
        const res = await exec(`sh ${shQuote(path)} 2>&1`, null, timeoutMs);
        const out = ((res.s || "") + (res.r || "")).trim();
        const status = res.e === 0 ? t("toast.test_passed") : t("toast.test_failed");
        showTestOutput(`$ sh ${path}\n${out || t("action.no_output")}\n\n[${status}] (exit ${res.e})`);
        showToast(status);
    }

    $('btn-run-smoke').onclick = () => runTestScript('device-smoke.sh', 60000);
    $('btn-run-benchmark').onclick = () => runTestScript('device-benchmark.sh', 120000);

    $('btn-debug').onclick = async () => {
        showToast(t("toast.generating"));
        await exec(`${aghctl} debug 2>/dev/null`, null, 120000);
        showToast(`${t("toast.generated")} ${debugLogPath}`);
    };

    $('btn-open-debug').onclick = async () => {
        // Use system action to open the file instead of internal viewer
        await exec(`am start -a android.intent.action.VIEW -d "file://${debugLogPath}" -t "text/plain" || am start -a android.intent.action.VIEW -d "content://com.android.externalstorage.documents/document/primary%3A${debugLogPath.replace(/^\/data\/adb\//, 'adb/')}" -t "text/plain"`);
        showToast(t("toast.opening_file"));
    };

    document.addEventListener("languageChanged", () => {
        if (currentStatus === "running" || currentStatus === "stopped") {
            elements.statusText.textContent = configErrorActive
                ? t("status.config_error")
                : t(`status.${currentStatus}`);
            if (!actionBusy) setToggleState(currentStatus === "running");
        }

        if (elements.logContent.textContent === t("toast.no_logs")) {
            elements.logContent.textContent = t("logs.waiting");
        }

        renderFilterTable();

        if (currentTab === "history") {
            renderHistory();
            renderHistoryDetail(historyState.selectedItem);
        }
    });

    if (It) {
        // 先让页面完成首帧渲染，再去跑 root 命令
        setTimeout(refresh, 0);
        setInterval(() => {
            if (!document.hidden) refresh();
        }, 30000);
        document.addEventListener("visibilitychange", () => {
            if (!document.hidden) refresh();
        });
    } else {
        elements.statusText.textContent = t("toast.open_manager");
    }
})();
