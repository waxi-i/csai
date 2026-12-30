// 资产暴露管理：总览、攻击风险、边界资产发现、数据接入、扫描策略与任务记录。
// Values from cloud APIs and probed hosts are untrusted: every one goes through
// escapeHtml, and handlers read ids from data attributes instead of inline code.
(function () {
    'use strict';

    const state = {
        tab: 'overview', page: 1, timer: null, selected: new Set(), items: [], overview: null, path: 0, request: 0, runActive: '',
        exposures: { status: 'open', severity: '', category: '', q: '' },
        assets: { status: '', kind: '', q: '' },
    };
    const PAGE_SIZE = 20;

    function t(key, fallback, options) { return assetT('attackSurface.' + key, fallback, options); }
    function esc(value) { return escapeHtml(String(value == null ? '' : value)); }
    function attr(value) { return assetEscapeAttr(String(value == null ? '' : value)); }
    function el(id) { return document.getElementById(id); }
    function can(permission) { return typeof hasPermission !== 'function' || hasPermission(permission); }
    function toast(message, type) {
        if (typeof showNotification === 'function') showNotification(message, type || 'success');
        else alert(message);
    }
    function when(value) { return value ? new Date(value).toLocaleString() : '-'; }

    const labels = {
        severity: { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '提示' },
        category: { sensitive_service: '敏感服务', admin_console: '管理后台', cloud_config: '云配置', certificate: '证书', dns: '域名解析', info_leak: '信息泄露', public_exposure: '公网暴露' },
        exposure: { open: '待处理', tracked: '已转漏洞', ignored: '已忽略', resolved: '已修复' },
        asset: { pending: '待确认', managed: '已入库', ignored: '已忽略' },
        kind: { ip: '公网 IP', domain: '域名', bucket: '存储桶' },
        provider: { aliyun: '阿里云', huawei: '华为云', aws: 'AWS', ucloud: 'UCloud', manual: '手动授权', mysql: '资产平台' },
        resource: { eip: 'EIP', ecs: 'ECS 主机', ec2: 'EC2 主机', uhost: 'UHost 主机', clb: 'CLB', alb: 'ALB', nlb: 'NLB', elb: 'ELB', ulb: 'ULB', nat: 'NAT 网关', eni: '弹性网卡', havip: '高可用 IP', rds: '云数据库', udb: '云数据库', uphost: '物理机', bucket: '存储桶', dns: '域名', manual: '手动授权', instance: '云资源' },
        run: { running: '运行中', completed: '已完成', partial: '部分完成', failed: '失败', cancelled: '已取消' },
        mode: { full: '同步并探测', sync: '仅同步资产', probe: '仅外部探测' },
    };
    function label(group, key) { return t(group + '.' + key, (labels[group] || {})[key] || key); }
    function severityBadge(level) { return `<span class="asset-risk asset-risk--${attr(level)}">${esc(label('severity', level))}</span>`; }

    async function request(url, options) {
        const opts = options ? { ...options, headers: { 'Content-Type': 'application/json' } } : undefined;
        const response = await apiFetch('/api/attack-surface' + url, opts);
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
        return data;
    }

    function initAttackSurfacePage() {
        void switchSurfaceTab(state.tab);
        void pollRun();
    }

    function visible() { return !!el('page-attack-surface')?.classList.contains('active'); }

    // Polls only while a run is active and the page is open.
    async function pollRun() {
        clearTimeout(state.timer);
        if (!visible()) return;
        let run = null;
        try { run = ((await request('/runs')).runs || [])[0] || null; } catch (error) { return; }
        const active = run && run.status === 'running';
        const banner = el('as-run-banner');
        el('as-start').disabled = !!active;
        banner.hidden = !active;
        if (active) {
            banner.innerHTML = `<span class="as-spinner" aria-hidden="true"></span><span>${esc(t('running', '正在扫描'))}：${esc(run.stage || t('preparing', '准备中'))}</span>`
                + (can('attacksurface:execute') ? `<button type="button" class="btn-link" data-as-cancel="${attr(run.id)}">${esc(t('cancelRun', '取消'))}</button>` : '');
            state.runActive = run.id;
            state.timer = setTimeout(pollRun, 3000);
        } else if (state.runActive) {
            state.runActive = '';
            const failed = run && run.status === 'failed';
            toast(`${t('runFinished', '扫描结束')}：${run ? label('run', run.status) : ''}${run && run.error ? '，' + run.error : ''}`, failed ? 'error' : 'success');
            void switchSurfaceTab(state.tab);
        }
    }

    async function startSurfaceRun(mode) {
        try {
            const run = await request('/runs', { method: 'POST', body: JSON.stringify({ mode }) });
            state.runActive = run.id;
            closeSurfaceDrawer();
        } catch (error) { toast(error.message, 'error'); }
        void pollRun();
    }

    async function switchSurfaceTab(tab) {
        if (state.tab !== tab) { state.page = 1; state.selected.clear(); }
        state.tab = tab;
        document.querySelectorAll('[data-as-tab]').forEach(button => {
            const active = button.dataset.asTab === tab;
            button.classList.toggle('active', active);
            button.setAttribute('aria-selected', String(active));
        });
        if (tab === 'overview') return loadOverview();
        renderListShell();
        return loadList();
    }

    // ---- overview ----

    async function loadOverview() {
        const body = el('as-body'), ticket = ++state.request;
        if (!state.overview) body.innerHTML = `<p class="muted">${esc(t('loading', '加载中...'))}</p>`;
        try {
            const data = await request('/overview');
            if (ticket !== state.request) return;
            state.overview = data;
            state.path = 0;
            renderOverview();
        } catch (error) {
            if (ticket === state.request) body.innerHTML = `<p class="as-empty">${esc(error.message)}</p>`;
        }
    }

    function stat(value, name, tone, target) {
        return `<button type="button" class="as-stat${tone ? ' as-stat--' + tone : ''}" data-as-goto="${attr(target)}"><strong>${esc(value)}</strong><span>${esc(name)}</span></button>`;
    }

    function bars(items, group) {
        const top = Math.max(1, ...items.map(item => item.count));
        if (!items.length) return `<p class="as-empty">${esc(t('noData', '暂无数据'))}</p>`;
        return `<ul class="as-bars">${items.map(item => `<li><span>${esc(label(group, item.key))}</span><i><b style="width:${Math.round(item.count / top * 100)}%"></b></i><em>${esc(item.count)}</em></li>`).join('')}</ul>`;
    }

    function renderOverview() {
        const d = state.overview, severity = d.severity || {};
        if (!d.last_run) {
            el('as-body').innerHTML = `<div class="asset-panel as-welcome"><h3>${esc(t('emptyTitle', '还没有扫描过'))}</h3><p>${esc(t('emptyHint', '先在“数据接入”里添加云账号或资产数据源，再点“开始扫描”。只会扫描云账号名下的资产和你明确授权的目标。'))}</p><button type="button" class="btn-primary" data-as-open="policy">${esc(t('policy', '扫描策略'))}</button></div>`;
            return;
        }
        const run = d.last_run;
        el('as-body').innerHTML = `
            <div class="as-stats">
                ${stat((severity.critical || 0) + (severity.high || 0), t('statHigh', '高危及以上暴露'), (severity.critical || severity.high) ? 'danger' : '', 'exposures')}
                ${stat(d.exposures, t('statOpen', '待处理暴露点'), '', 'exposures')}
                ${stat(d.new_exposures_7d, t('statNew', '近 7 天新增'), '', 'exposures')}
                ${stat(d.public_ips, label('kind', 'ip'), '', 'assets')}
                ${stat(d.domains, label('kind', 'domain'), '', 'assets')}
                ${stat(d.open_ports, t('statPorts', '开放端口'), '', 'assets')}
                ${stat(d.pending_assets, t('statPending', '未入库资产'), d.pending_assets ? 'warning' : '', 'assets')}
            </div>
            <p class="as-lastrun">${esc(t('lastRun', '最近扫描'))}：${esc(when(run.started_at))} · ${esc(label('run', run.status))}${run.error ? ' · ' + esc(run.error) : ''}${(run.warnings || []).length ? ` · <button type="button" class="btn-link" data-as-open="runs">${esc(t('warningCount', `${run.warnings.length} 条提示`, { count: run.warnings.length }))}</button>` : ''}</p>
            <div class="as-grid as-grid--paths">
                <section class="asset-panel"><div class="as-panel-head"><h3>${esc(t('topPaths', 'Top5 风险路径'))}</h3><span class="muted">${esc(t('pathTotal', `共 ${d.paths_total} 条`, { count: d.paths_total }))}</span></div><div id="as-paths"></div></section>
                <section class="asset-panel"><div class="as-panel-head"><h3>${esc(t('pathTypes', '攻击路径类型'))}</h3></div>${bars(d.path_types || [], 'category')}</section>
            </div>
            <div class="as-grid">
                <section class="asset-panel"><div class="as-panel-head"><h3>${esc(t('byCategory', '暴露点类型'))}</h3></div>${bars(d.categories || [], 'category')}</section>
                <section class="asset-panel"><div class="as-panel-head"><h3>${esc(t('riskyAssets', '风险资产类型'))}</h3></div>${bars(d.risky_assets || [], 'resource')}</section>
                <section class="asset-panel"><div class="as-panel-head"><h3>${esc(t('byProvider', '资产来源'))}</h3></div>${bars(d.providers || [], 'provider')}</section>
            </div>`;
        renderPaths();
    }

    const nodeIcons = {
        internet: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
        network: '<circle cx="12" cy="12" r="3"/><path d="M12 3v6M12 15v6M3 12h6M15 12h6"/>',
        balancer: '<circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="12" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 7v10M12 11H5v6M12 11h7v6"/>',
        host: '<rect x="4" y="4" width="16" height="7" rx="1.5"/><rect x="4" y="13" width="16" height="7" rx="1.5"/><path d="M8 7.5h.01M8 16.5h.01"/>',
        store: '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    };
    function nodeIcon(type) {
        const kind = type === 'internet' ? 'internet' : ['clb', 'alb', 'nlb', 'elb', 'ulb'].includes(type) ? 'balancer'
            : ['rds', 'udb', 'bucket'].includes(type) ? 'store' : ['ecs', 'ec2', 'uhost', 'uphost', 'instance'].includes(type) ? 'host' : 'network';
        return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${nodeIcons[kind]}</svg>`;
    }

    function renderPaths() {
        const root = el('as-paths'), paths = state.overview.top_paths || [];
        if (!paths.length) { root.innerHTML = `<p class="as-empty">${esc(t('noPaths', '没有来自云账号的公网路径'))}</p>`; return; }
        const current = paths[state.path] || paths[0];
        const nodes = [{ type: 'internet', name: 'Internet', detail: '' }, ...current.nodes];
        root.innerHTML = `<div class="as-paths">
            <div class="as-path-list">${paths.map((path, index) => `<button type="button" data-as-path="${index}" class="${index === state.path ? 'active' : ''}" aria-pressed="${index === state.path}">${severityBadge(path.severity)}<span>${esc(path.title)}</span></button>`).join('')}</div>
            <ol class="as-chain">${nodes.map(node => `<li class="as-node as-node--${attr(node.type)}"><span class="as-node-icon">${nodeIcon(node.type)}</span><strong>${esc(node.type === 'internet' ? 'Internet' : label('resource', node.type))}</strong>${node.type === 'internet' ? '' : `<small title="${attr(node.name)}">${esc(node.name)}</small><small title="${attr(node.detail)}">${esc(node.detail)}</small>`}</li>`).join('')}</ol>
        </div>`;
    }

    // ---- lists ----

    function options(group, keys, value, all) {
        return `<option value="">${esc(all)}</option>` + keys.map(key => `<option value="${key}" ${key === value ? 'selected' : ''}>${esc(label(group, key))}</option>`).join('');
    }

    function renderListShell() {
        const exposures = state.tab === 'exposures', filter = state[state.tab];
        const filters = exposures
            ? `<select data-as-filter="status" aria-label="${attr(t('colStatus', '状态'))}">${options('exposure', ['open', 'tracked', 'ignored', 'resolved'], filter.status, t('allStatuses', '全部状态'))}</select>
               <select data-as-filter="severity" aria-label="${attr(t('colSeverity', '等级'))}">${options('severity', ['critical', 'high', 'medium', 'low'], filter.severity, t('allSeverities', '全部等级'))}</select>
               <select data-as-filter="category" aria-label="${attr(t('colCategory', '类型'))}">${options('category', ['sensitive_service', 'admin_console', 'cloud_config', 'certificate', 'dns', 'info_leak'], filter.category, t('allCategories', '全部类型'))}</select>`
            : `<select data-as-filter="status" aria-label="${attr(t('colStatus', '状态'))}">${options('asset', ['pending', 'managed', 'ignored'], filter.status, t('allStatuses', '全部状态'))}</select>
               <select data-as-filter="kind" aria-label="${attr(t('colCategory', '类型'))}">${options('kind', ['ip', 'domain', 'bucket'], filter.kind, t('allCategories', '全部类型'))}</select>`;
        const heads = exposures
            ? [t('colSeverity', '等级'), t('colExposure', '暴露点'), t('colTarget', '目标'), t('colCategory', '类型'), t('colResource', '资源'), t('colLastSeen', '最近发现'), t('colStatus', '状态')]
            : [t('colTarget', '目标'), t('colCategory', '类型'), t('colSource', '来源'), t('colResource', '资源'), t('colPorts', '开放端口'), t('colFirstSeen', '首次发现'), t('colStatus', '状态')];
        const pick = !exposures && can('attacksurface:write');
        el('as-body').innerHTML = `<div class="asset-toolbar"><div class="asset-toolbar-main">
                <input type="search" data-as-filter="q" value="${attr(filter.q)}" placeholder="${attr(t('search', '搜索目标、资源名称'))}" aria-label="${attr(t('search', '搜索目标、资源名称'))}">${filters}<span id="as-total" class="muted"></span></div></div>
            ${pick ? `<div id="as-batch" class="as-batch" hidden><strong id="as-batch-count"></strong>${can('asset:write') ? `<button type="button" class="btn-primary" data-as-batch="import">${esc(t('import', '加入资产库'))}</button>` : ''}<button type="button" class="btn-secondary" data-as-batch="ignore">${esc(t('ignore', '忽略'))}</button><button type="button" class="btn-secondary" data-as-batch="restore">${esc(t('restore', '恢复为待确认'))}</button></div>` : ''}
            <div class="asset-list-card"><div class="as-table-wrap"><table class="as-table"><thead><tr>${pick ? `<th class="as-check"><input type="checkbox" data-as-all aria-label="${attr(t('selectPage', '选择本页'))}"></th>` : ''}${heads.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody id="as-rows"></tbody></table></div><div id="as-pages" class="as-pages"></div></div>`;
    }

    async function loadList() {
        const tab = state.tab, ticket = ++state.request, rows = el('as-rows');
        const params = new URLSearchParams({ page: state.page, page_size: PAGE_SIZE });
        Object.entries(state[tab]).forEach(([key, value]) => { if (value) params.set(key, value); });
        try {
            const data = await request(`/${tab}?${params}`);
            if (ticket !== state.request) return; // a newer filter or tab won
            const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
            if (state.page > pages) { state.page = pages; return loadList(); }
            state.items = data[tab] || [];
            const span = el('as-body').querySelectorAll('th').length;
            rows.innerHTML = state.items.length ? state.items.map(tab === 'exposures' ? exposureRow : assetRow).join('') : `<tr><td colspan="${span}" class="as-empty">${esc(t('noData', '暂无数据'))}</td></tr>`;
            el('as-total').textContent = t('total', `共 ${data.total} 条`, { count: data.total });
            el('as-pages').innerHTML = `<button type="button" class="btn-secondary" data-as-page="${state.page - 1}" ${state.page <= 1 ? 'disabled' : ''}>${esc(t('prev', '上一页'))}</button><span>${state.page} / ${pages}</span><button type="button" class="btn-secondary" data-as-page="${state.page + 1}" ${state.page >= pages ? 'disabled' : ''}>${esc(t('next', '下一页'))}</button>`;
            syncSelection();
        } catch (error) {
            if (ticket === state.request) rows.innerHTML = `<tr><td colspan="9" class="as-empty">${esc(error.message)}</td></tr>`;
        }
    }

    function resourceCell(type, name, region) {
        return `<strong title="${attr(name)}">${esc(name || '-')}</strong><small>${esc([type ? label('resource', type) : '', region].filter(Boolean).join(' · '))}</small>`;
    }

    function exposureRow(item) {
        const target = item.target + (item.port ? ':' + item.port : '');
        return `<tr><td>${severityBadge(item.severity)}</td><td><button type="button" class="as-link" data-as-exposure="${attr(item.id)}">${esc(item.title)}</button></td>
            <td class="as-mono" title="${attr(target)}">${esc(target)}</td><td>${esc(label('category', item.category))}</td>
            <td>${resourceCell((item.resource_key || '').split(':')[0], item.resource_name, [item.provider ? label('provider', item.provider) : '', item.region].filter(Boolean).join(' '))}</td>
            <td>${esc(when(item.last_seen_at))}</td><td><span class="as-tag as-tag--${attr(item.status)}">${esc(label('exposure', item.status))}</span></td></tr>`;
    }

    function assetRow(item) {
        const pick = can('attacksurface:write') ? `<td class="as-check"><input type="checkbox" data-as-pick="${attr(item.id)}" aria-label="${attr(item.value)}"></td>` : '';
        const ports = item.open_ports || [];
        return `<tr>${pick}<td class="as-mono" title="${attr(item.value)}">${esc(item.value)}</td><td>${esc(label('kind', item.kind))}</td><td>${esc(label('provider', item.provider || 'manual'))}<small>${esc(item.account_id)}</small></td>
            <td>${resourceCell(item.resource_type, item.resource_name, item.region)}</td><td class="as-mono">${item.last_probed_at ? esc(ports.join(', ') || t('noPorts', '无')) : `<span class="muted">${esc(t('notProbed', '未探测'))}</span>`}</td>
            <td>${esc(when(item.first_seen_at))}</td><td><span class="as-tag as-tag--${attr(item.status)}">${esc(label('asset', item.status))}</span></td></tr>`;
    }

    function syncSelection() {
        const bar = el('as-batch');
        if (!bar) return;
        const boxes = [...document.querySelectorAll('[data-as-pick]')];
        boxes.forEach(box => { box.checked = state.selected.has(box.dataset.asPick); });
        const all = document.querySelector('[data-as-all]');
        all.checked = boxes.length > 0 && boxes.every(box => box.checked);
        bar.hidden = !state.selected.size;
        el('as-batch-count').textContent = t('selected', `已选 ${state.selected.size} 个`, { count: state.selected.size });
    }

    async function runBatch(action) {
        try {
            const data = await request('/assets', { method: 'POST', body: JSON.stringify({ ids: [...state.selected], action }) });
            toast(t('updated', `已更新 ${data.updated} 个资产`, { count: data.updated }));
            state.selected.clear();
        } catch (error) { toast(error.message, 'error'); }
        void loadList();
    }

    // ---- drawer ----

    function openDrawer(title, html) {
        el('as-drawer-title').textContent = title;
        el('as-drawer-body').innerHTML = html;
        openAppModal('as-drawer', { focus: false });
    }
    function closeSurfaceDrawer() { closeAppModal('as-drawer'); }

    function field(name, value) { return `<div><dt>${esc(name)}</dt><dd>${esc(value || '-')}</dd></div>`; }

    function openExposure(id) {
        const item = state.items.find(row => row.id === id);
        if (!item) return;
        const actions = [];
        if (item.vulnerability_id) actions.push(`<a class="btn-secondary" href="#vulnerabilities?id=${encodeURIComponent(item.vulnerability_id)}" data-as-close>${esc(t('viewVulnerability', '查看漏洞'))}</a>`);
        if (can('attacksurface:write')) {
            if (item.status === 'open' && can('vulnerability:write')) actions.push(`<button type="button" class="btn-primary" data-as-convert="${attr(id)}">${esc(t('convert', '转为漏洞'))}</button>`);
            if (item.status === 'open') actions.push(`<button type="button" class="btn-secondary" data-as-status="ignored" data-id="${attr(id)}">${esc(t('ignore', '忽略'))}</button><button type="button" class="btn-secondary" data-as-status="resolved" data-id="${attr(id)}">${esc(t('markResolved', '标记为已修复'))}</button>`);
            else if (item.status !== 'tracked') actions.push(`<button type="button" class="btn-secondary" data-as-status="open" data-id="${attr(id)}">${esc(t('reopen', '重新打开'))}</button>`);
        }
        openDrawer(item.title, `<div class="as-detail"><p>${severityBadge(item.severity)} <span class="as-tag as-tag--${attr(item.status)}">${esc(label('exposure', item.status))}</span></p>
            <dl>${field(t('colTarget', '目标'), item.target + (item.port ? ':' + item.port : ''))}${field(t('colResource', '资源'), [item.provider ? label('provider', item.provider) : '', item.region, item.resource_name].filter(Boolean).join(' · '))}
            ${field(t('evidence', '证据'), item.evidence)}${field(t('recommendation', '处理建议'), item.recommendation)}${field(t('colFirstSeen', '首次发现'), when(item.first_seen_at))}${field(t('colLastSeen', '最近发现'), when(item.last_seen_at))}
            ${item.resolved_at ? field(t('resolvedAt', '修复时间'), when(item.resolved_at)) : ''}${item.note ? field(t('note', '备注'), item.note) : ''}</dl>
            ${item.status === 'open' && can('attacksurface:write') ? `<label class="as-field"><span>${esc(t('noteHint', '备注（忽略时必填）'))}</span><textarea id="as-note" rows="3" maxlength="500"></textarea></label>` : ''}
            <div class="as-actions">${actions.join('')}</div></div>`);
    }

    async function setExposure(id, status) {
        try {
            await request('/exposures/' + encodeURIComponent(id), { method: 'PUT', body: JSON.stringify({ status, note: el('as-note')?.value || '' }) });
            closeSurfaceDrawer();
            void loadList();
        } catch (error) { toast(error.message, 'error'); }
    }

    async function convertExposure(button) {
        button.disabled = true;
        try {
            await request(`/exposures/${encodeURIComponent(button.dataset.asConvert)}/vulnerability`, { method: 'POST', body: '{}' });
            toast(t('converted', '已转为漏洞'));
            closeSurfaceDrawer();
            void loadList();
        } catch (error) { button.disabled = false; toast(error.message, 'error'); }
    }

    async function openSurfaceRuns() {
        try {
            const runs = (await request('/runs')).runs || [];
            openDrawer(t('runs', '任务记录'), runs.length ? `<ul class="as-runs">${runs.map(run => {
                const s = run.stats || {};
                const numbers = [[t('runAssets', '公网资产'), s.public_assets], [t('runPorts', '开放端口'), s.open_ports], [t('runNew', '新增'), s.new_exposures], [t('runResolved', '修复'), s.resolved_exposures]].filter(item => item[1] != null).map(item => `${item[0]} ${item[1]}`).join(' · ');
                return `<li><div><strong>${esc(label('mode', run.mode))}</strong><span class="as-tag as-tag--${attr(run.status)}">${esc(label('run', run.status))}</span></div>
                    <small>${esc(when(run.started_at))} · ${esc(run.trigger === 'schedule' ? t('scheduled', '定时') : run.triggered_by || t('manual', '手动'))}${numbers ? ' · ' + esc(numbers) : ''}</small>
                    ${run.error ? `<p class="as-error">${esc(run.error)}</p>` : ''}${(run.warnings || []).length ? `<details><summary>${esc(t('warningCount', `${run.warnings.length} 条提示`, { count: run.warnings.length }))}</summary><ul>${run.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></details>` : ''}</li>`;
            }).join('')}</ul>` : `<p class="as-empty">${esc(t('noData', '暂无数据'))}</p>`);
        } catch (error) { toast(error.message, 'error'); }
    }

    async function openSurfacePolicy() {
        let data;
        try { data = await request('/policy'); } catch (error) { toast(error.message, 'error'); return; }
        const p = data.policy, disabled = can('attacksurface:config') ? '' : 'disabled';
        const check = (name, text) => `<label class="as-switch"><input type="checkbox" name="${name}" ${p[name] ? 'checked' : ''}><span>${esc(text)}</span></label>`;
        const area = (name, title, hint) => `<label class="as-field"><span>${esc(title)}</span><textarea name="${name}" rows="4" spellcheck="false">${esc((p[name] || []).join('\n'))}</textarea><small>${esc(hint)}</small></label>`;
        openDrawer(t('policy', '扫描策略'), `<form id="as-policy"><fieldset ${disabled}>
            ${check('include_cloud', t('includeCloud', '同步云账号，并扫描其公网资产'))}
            <h3>${esc(t('scope', '扫描范围'))}</h3>
            ${area('allow_targets', t('allowTargets', '额外授权目标'), t('allowHint', '每行一个：公网 IP、网段、域名或 *.域名。*.域名 只授权资产库里匹配的域名。'))}
            ${area('exclude', t('exclude', '排除目标'), t('excludeHint', '优先级最高，域名会连同子域名一起排除。'))}
            <label class="as-field"><span>${esc(t('extraPorts', '额外端口'))}</span><input name="extra_ports" value="${attr(p.extra_ports)}" placeholder="8000-8100, 9999"><small>${esc(t('portsHint', '默认已包含常见 Web 端口和高危服务端口。'))}</small></label>
            ${check('web_checks', t('webChecks', '检查管理后台和信息泄露（只发送 GET 请求）'))}
            <h3>${esc(t('schedule', '定时扫描'))}</h3>
            ${check('schedule_enabled', t('scheduleEnabled', '启用定时扫描'))}
            <div class="as-row"><label class="as-field"><span>${esc(t('cron', 'Cron 表达式'))}</span><input name="cron_expr" value="${attr(p.cron_expr)}"></label>
            <label class="as-field"><span>${esc(t('concurrency', '并发连接数'))}</span><input name="concurrency" type="number" min="1" max="500" value="${attr(p.concurrency)}"></label></div>
            <div class="as-row"><label class="as-field"><span>${esc(t('windowStart', '允许时段开始'))}</span><input name="window_start" type="time" value="${attr(p.window_start)}"></label>
            <label class="as-field"><span>${esc(t('windowEnd', '允许时段结束'))}</span><input name="window_end" type="time" value="${attr(p.window_end)}"></label></div>
            <p class="muted">${esc(t('nextRun', '下次执行'))}：${esc(when(data.next_run_at))}</p></fieldset>
            <div class="as-actions">${disabled ? '' : `<button type="submit" class="btn-primary">${esc(t('save', '保存策略'))}</button>`}${can('attacksurface:execute') ? `<button type="button" class="btn-secondary" data-as-run="sync">${esc(label('mode', 'sync'))}</button><button type="button" class="btn-secondary" data-as-run="probe">${esc(label('mode', 'probe'))}</button>` : ''}</div></form>`);
    }

    async function savePolicy(form) {
        const f = form.elements, lines = name => f[name].value.split(/[\n,，]/).map(v => v.trim()).filter(Boolean);
        const policy = {
            include_cloud: f.include_cloud.checked, web_checks: f.web_checks.checked, schedule_enabled: f.schedule_enabled.checked,
            allow_targets: lines('allow_targets'), exclude: lines('exclude'), extra_ports: f.extra_ports.value.trim(), cron_expr: f.cron_expr.value.trim(),
            window_start: f.window_start.value, window_end: f.window_end.value, concurrency: Number(f.concurrency.value) || 0,
        };
        try {
            await request('/policy', { method: 'PUT', body: JSON.stringify(policy) });
            toast(t('saved', '策略已保存'));
            closeSurfaceDrawer();
        } catch (error) { toast(error.message, 'error'); }
    }

    // ---- 数据接入：云账号与资产数据源 ----
    const PROVIDERS = ['aliyun', 'huawei', 'aws', 'ucloud'];
    // 新建数据源时的起始查询，对应资产平台的当前快照表；字段用 AS 对应，可改。
    const SOURCE_QUERIES = [
        { name: 'cloud', sql: `SELECT id AS resource_id, Type AS resource_type, Account AS account, region, name,
       public_ip AS address,
       CASE WHEN Account LIKE 'ali%' THEN 'aliyun'
            WHEN Account LIKE 'hw%' THEN 'huawei'
            WHEN Account LIKE 'aws%' THEN 'aws'
            ELSE '' END AS provider
FROM cloud_list_new
WHERE public_ip <> '' AND updated_at >= NOW() - INTERVAL 3 DAY` },
        { name: 'domain', sql: `SELECT id AS resource_id, 'domain' AS resource_type, account, domain AS address,
       domain AS name, owner AS responsible_person
FROM domain
WHERE status = 'active'` },
    ];

    async function openSurfaceConnections(testId) {
        const manage = can('attacksurface:config');
        let data, managed = [];
        try {
            data = await request('/policy');
            if (manage) managed = (await request('/connections')).connections;
        } catch (error) { toast(error.message, 'error'); return; }
        state.connections = managed;
        const row = (kind, item, detail, own) => `<li><div><strong>${esc(item.name)}</strong><small>${esc(detail.filter(Boolean).join(' · '))}</small></div>
            <span class="as-row-actions">${item.disabled ? `<span class="as-tag">${esc(t('disabled', '已停用'))}</span>` : manage ? `<button type="button" class="btn-link" data-as-test="${attr(item.id)}" data-kind="${kind}">${esc(t('test', '测试'))}</button>` : ''}${own
            ? `<button type="button" class="btn-link" data-as-edit="${attr(item.id)}">${esc(t('edit', '编辑'))}</button><button type="button" class="btn-link as-danger" data-as-delete="${attr(item.id)}">${esc(t('delete', '删除'))}</button>`
            : !item.managed ? `<span class="as-tag">${esc(t('fromFile', '配置文件'))}</span>` : ''}</span></li>`;
        const scanText = item => item.scan ? t('sourceScan', '授权探测') : t('sourceNoScan', '仅登记，不探测');
        const cloud = managed.filter(c => c.kind === 'cloud').map(c => row('accounts', c, [label('provider', c.provider), c.key_hint, (c.regions || []).join('、') || t('allRegions', '全部区域')], true))
            .concat((data.accounts || []).filter(a => !manage || !a.managed).map(a => row('accounts', a, [label('provider', a.provider), (a.regions || []).join('、') || t('allRegions', '全部区域')], false)));
        const sources = managed.filter(c => c.kind === 'mysql').map(c => row('sources', c, [`${c.host}:${c.port}/${c.database}`, scanText(c)], true))
            .concat((data.sources || []).filter(a => !manage || !a.managed).map(a => row('sources', a, [a.type, scanText(a)], false)));
        const section = (kind, title, rows, error, empty) => `<div class="as-section-head"><h3>${esc(title)}</h3>${manage ? `<button type="button" class="btn-secondary" data-as-new="${kind}">${esc(t('add', '新建'))}</button>` : ''}</div>
            ${error ? `<p class="as-error">${esc(error)}</p>` : ''}${rows.length ? `<ul class="as-accounts">${rows.join('')}</ul>` : error ? '' : `<p class="as-empty">${esc(empty)}</p>`}`;
        openDrawer(t('connections', '数据接入'), `<div class="as-connections">
            <div id="as-test-result" aria-live="polite"></div>
            ${section('cloud', t('cloudAccounts', '云账号'), cloud, data.accounts_error, t('noAccounts', '还没有配置云账号'))}
            ${section('mysql', t('assetSources', '资产数据源'), sources, data.sources_error, t('noSources', '还没有配置资产数据源'))}
            ${(data.stale_accounts || []).length ? `<h3>${esc(t('staleTitle', '已移除或停用'))}</h3><p class="muted">${esc(t('staleAccounts', '以下账号已不在配置中或已停用，数据是上次同步的结果：'))}</p><ul class="as-accounts">${data.stale_accounts.map(a => `<li><div><strong>${esc(a.name)}</strong><small>${esc([label('provider', a.provider), a.name === a.id ? '' : a.id].filter(Boolean).join(' · '))}</small></div>${manage ? `<span class="as-row-actions"><button type="button" class="btn-link" data-as-purge="${attr(a.id)}">${esc(t('purge', '清除数据'))}</button></span>` : ''}</li>`).join('')}</ul>` : ''}
            <p class="muted">${esc(t('connectionsHint', `密钥加密保存，保存后不再显示。也可以继续用服务器上的 ${data.accounts_file} 和 ${data.sources_file}。`, { accounts: data.accounts_file, sources: data.sources_file }))}</p></div>`);
        const button = testId && document.querySelector(`[data-as-test="${CSS.escape(testId)}"]`);
        if (button) void testConnection(button);
    }

    function queryRow(query) {
        return `<div class="as-query"><div class="as-row"><label class="as-field"><span>${esc(t('queryName', '查询名称'))}</span><input name="query_name" value="${attr(query.name)}" maxlength="64" required></label><button type="button" class="btn-link as-danger" data-as-query-remove>${esc(t('delete', '删除'))}</button></div>
            <label class="as-field"><span>SQL</span><textarea name="query_sql" rows="8" spellcheck="false" required>${esc(query.sql)}</textarea></label></div>`;
    }

    function openConnectionForm(kind, item) {
        const c = item || { kind, provider: 'aliyun', port: 3306, tls: 'required', import: true, scan: false, queries: SOURCE_QUERIES };
        const keep = item ? t('keepSecret', '已保存，留空则不修改') : '';
        const input = (name, title, options = {}) => `<label class="as-field"><span>${esc(title)}</span><input name="${name}" type="${options.type || 'text'}" value="${attr(options.value == null ? '' : options.value)}" placeholder="${attr(options.placeholder || '')}" autocomplete="${options.type === 'password' ? 'new-password' : 'off'}" spellcheck="false" ${options.required ? 'required' : ''}>${options.hint ? `<small>${esc(options.hint)}</small>` : ''}</label>`;
        const select = (name, title, options, value, locked) => `<label class="as-field"><span>${esc(title)}</span><select name="${name}" ${locked ? 'disabled' : ''}>${options.map(([v, text]) => `<option value="${v}" ${v === value ? 'selected' : ''}>${esc(text)}</option>`).join('')}</select></label>`;
        const check = (name, text, on, hint) => `<label class="as-switch"><input type="checkbox" name="${name}" ${on ? 'checked' : ''}><span>${esc(text)}</span></label>${hint ? `<p class="muted">${esc(hint)}</p>` : ''}`;
        const insecure = location.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
        const fields = kind === 'cloud' ? `
            ${select('provider', t('cloudProvider', '云厂商'), PROVIDERS.map(p => [p, label('provider', p)]), c.provider, !!item)}
            ${input('access_key_id', 'Access Key ID', { required: !item, placeholder: item ? `${c.key_hint} · ${keep}` : '', hint: t('keyHint', '请用只读子账号的密钥，不要用主账号。') })}
            ${input('access_key_secret', 'Access Key Secret', { type: 'password', required: !item, placeholder: keep })}
            ${input('session_token', t('sessionToken', 'Session Token（临时凭证才需要）'), { type: 'password', placeholder: keep })}
            ${input('regions', t('regions', '区域'), { value: (c.regions || []).join(', '), placeholder: 'cn-hangzhou, cn-shanghai', hint: t('regionsHint', '留空表示全部区域。') })}` : `
            <div class="as-row">${input('host', t('host', '主机'), { value: c.host, required: true })}${input('port', t('port', '端口'), { type: 'number', value: c.port, required: true })}</div>
            ${input('database', t('database', '数据库'), { value: c.database, required: true })}
            <div class="as-row">${input('username', t('username', '用户名'), { value: c.username, required: true })}${input('password', t('password', '密码'), { type: 'password', required: !item, placeholder: keep })}</div>
            <p class="muted">${esc(t('sourceUserHint', '请用只能 SELECT 所需表的只读账号。修改主机、端口、用户名或 TLS 时要重新输入密码。'))}</p>
            ${select('tls', 'TLS', [['required', t('tlsRequired', '加密，不校验证书')], ['verify', t('tlsVerify', '加密并校验证书')], ['off', t('tlsOff', '不加密（仅限内网）')]], c.tls)}
            ${check('import', t('importLibrary', '同时写入资产库'), c.import)}
            ${check('scan', t('scanAllowed', '授权从外部探测这些公网资产'), c.scan, t('scanHint', '不勾选时只登记，不扫描。'))}
            <h3>${esc(t('queries', '查询'))}</h3><p class="muted">${esc(t('queriesHint', '只允许 SELECT。用 AS 把列对应到 address（必填）、resource_id、resource_type、name、provider、account、region、responsible_person、department、business_system、environment、criticality、tags。'))}</p>
            <div id="as-queries">${(c.queries || []).map(queryRow).join('')}</div><button type="button" class="btn-secondary" data-as-query-add>${esc(t('addQuery', '添加查询'))}</button>`;
        openDrawer(item ? t('editConnection', '编辑数据接入') : kind === 'cloud' ? t('newAccount', '新建云账号') : t('newSource', '新建资产数据源'), `<form id="as-connection" data-kind="${attr(kind)}" data-id="${attr(item ? item.id : '')}" autocomplete="off">
            ${insecure ? `<p class="as-error">${esc(t('insecure', '当前页面不是 HTTPS，密钥会明文传输。请先改用 HTTPS 访问。'))}</p>` : ''}
            ${input('name', t('name', '名称'), { value: c.name, required: true })}${fields}
            ${check('disabled', t('disableConnection', '停用'), c.disabled)}
            <p id="as-connection-error" class="as-error" role="alert"></p>
            <div class="as-actions"><button type="submit" class="btn-primary">${esc(t('saveTest', '保存并测试'))}</button><button type="button" class="btn-secondary" data-as-open="connections">${esc(t('back', '返回'))}</button></div></form>`);
        document.querySelector('#as-connection input[name=name]').focus();
    }

    async function saveConnection(form) {
        const f = form.elements, kind = form.dataset.kind, id = form.dataset.id, text = name => f[name].value.trim();
        const body = { kind, name: text('name'), disabled: f.disabled.checked };
        if (kind === 'cloud') Object.assign(body, { provider: f.provider.value, access_key_id: text('access_key_id'), access_key_secret: text('access_key_secret'), session_token: text('session_token'), regions: text('regions').split(/[\s,，]+/).filter(Boolean) });
        else Object.assign(body, {
            host: text('host'), port: Number(text('port')), database: text('database'), username: text('username'), password: f.password.value, tls: f.tls.value, import: f.import.checked, scan: f.scan.checked,
            queries: [...form.querySelectorAll('.as-query')].map(q => ({ name: q.querySelector('[name=query_name]').value.trim(), sql: q.querySelector('[name=query_sql]').value.trim() })),
        });
        const submit = form.querySelector('[type=submit]'), message = el('as-connection-error');
        submit.disabled = true;
        message.textContent = '';
        try {
            const saved = await request('/connections' + (id ? '/' + encodeURIComponent(id) : ''), { method: id ? 'PUT' : 'POST', body: JSON.stringify(body) });
            toast(t('connectionSaved', '已保存'));
            await openSurfaceConnections(saved.id);
        } catch (error) { message.textContent = error.message; submit.disabled = false; }
    }

    async function deleteConnection(id) {
        const item = (state.connections || []).find(c => c.id === id);
        if (!item || !confirm(t('deleteConfirm', `删除“${item.name}”及其密钥？已同步的数据会保留，可再单独清除。`, { name: item.name }))) return;
        try {
            await request('/connections/' + encodeURIComponent(id), { method: 'DELETE' });
            await openSurfaceConnections();
        } catch (error) { toast(error.message, 'error'); }
    }

    async function testConnection(button) {
        const box = el('as-test-result'), kind = button.dataset.kind, name = button.closest('li').querySelector('strong').textContent;
        const line = (cls, title, text) => `<p class="${cls}"><strong>${esc(title)}</strong>：${esc(text)}</p>`;
        button.disabled = true;
        box.innerHTML = line('muted', name, t('testing', '正在查询...'));
        try {
            const data = await request(`/${kind}/${encodeURIComponent(button.dataset.asTest)}/test`, { method: 'POST', body: '{}' });
            box.innerHTML = kind === 'accounts'
                ? line('as-ok', name, t('testAccountResult', `读取到 ${data.resources} 个资源，${data.public_ips} 个公网 IP、${data.domains} 个域名`, { resources: data.resources, ips: data.public_ips, domains: data.domains })) + data.warnings.map(w => `<p class="as-error">${esc(w)}</p>`).join('')
                : data.results.map(r => r.error ? line('as-error', `${name} / ${r.query}`, r.error)
                    : line('as-ok', `${name} / ${r.query}`, t('testResult', `读取 ${r.rows} 行，得到 ${r.public_ips} 个公网 IP、${r.domains} 个域名，${r.invalid} 个地址无效`, { rows: r.rows, ips: r.public_ips, domains: r.domains, invalid: r.invalid }))).join('');
        } catch (error) { box.innerHTML = line('as-error', name, error.message); }
        button.disabled = false;
        box.scrollIntoView({ block: 'nearest' });
    }

    async function purgeAccount(id) {
        if (!confirm(t('purgeConfirm', `清除账号 ${id} 的资产、路径和未处理暴露点？`, { id }))) return;
        try {
            await request('/accounts/' + encodeURIComponent(id), { method: 'DELETE' });
            await openSurfaceConnections();
            void switchSurfaceTab(state.tab);
        } catch (error) { toast(error.message, 'error'); }
    }

    // ---- events ----

    document.addEventListener('click', event => {
        const node = event.target.closest('[data-as-goto],[data-as-path],[data-as-page],[data-as-exposure],[data-as-open],[data-as-cancel],[data-as-batch],[data-as-convert],[data-as-status],[data-as-run],[data-as-purge],[data-as-test],[data-as-new],[data-as-edit],[data-as-delete],[data-as-query-add],[data-as-query-remove],[data-as-close]');
        if (!node) return;
        const d = node.dataset;
        if (d.asGoto) {
            if (d.asGoto === 'exposures') state.exposures = { status: 'open', severity: '', category: '', q: '' };
            void switchSurfaceTab(d.asGoto);
        } else if (d.asPath != null) { state.path = Number(d.asPath); renderPaths(); }
        else if (d.asPage) { state.page = Number(d.asPage); void loadList(); }
        else if (d.asExposure) openExposure(d.asExposure);
        else if (d.asOpen) void (d.asOpen === 'runs' ? openSurfaceRuns() : d.asOpen === 'connections' ? openSurfaceConnections() : openSurfacePolicy());
        else if (d.asCancel) request(`/runs/${encodeURIComponent(d.asCancel)}/cancel`, { method: 'POST', body: '{}' }).catch(error => toast(error.message, 'error')).then(pollRun);
        else if (d.asBatch) void runBatch(d.asBatch);
        else if (d.asConvert) void convertExposure(node);
        else if (d.asStatus) void setExposure(d.id, d.asStatus);
        else if (d.asTest) void testConnection(node);
        else if (d.asNew) openConnectionForm(d.asNew);
        else if (d.asEdit) { const item = (state.connections || []).find(c => c.id === d.asEdit); if (item) openConnectionForm(item.kind, item); }
        else if (d.asDelete) void deleteConnection(d.asDelete);
        else if (d.asQueryAdd != null) el('as-queries').insertAdjacentHTML('beforeend', queryRow({ name: '', sql: '' }));
        else if (d.asQueryRemove != null) node.closest('.as-query').remove();
        else if (d.asPurge) void purgeAccount(d.asPurge);
        else if (d.asRun) void startSurfaceRun(d.asRun);
        else if (d.asClose != null) closeSurfaceDrawer();
    });
    document.addEventListener('change', event => {
        const d = event.target.dataset || {};
        if (d.asFilter && d.asFilter !== 'q') { state[state.tab][d.asFilter] = event.target.value; state.page = 1; void loadList(); }
        else if (d.asPick) { if (event.target.checked) state.selected.add(d.asPick); else state.selected.delete(d.asPick); syncSelection(); }
        else if (d.asAll != null) {
            document.querySelectorAll('[data-as-pick]').forEach(box => { if (event.target.checked) state.selected.add(box.dataset.asPick); else state.selected.delete(box.dataset.asPick); });
            syncSelection();
        }
    });
    let typing = null;
    document.addEventListener('input', event => {
        if ((event.target.dataset || {}).asFilter !== 'q') return;
        clearTimeout(typing);
        const tab = state.tab, value = event.target.value;
        typing = setTimeout(() => { if (state.tab !== tab) return; state[tab].q = value.trim(); state.page = 1; void loadList(); }, 300);
    });
    document.addEventListener('submit', event => {
        if (event.target.id === 'as-policy') { event.preventDefault(); void savePolicy(event.target); }
        else if (event.target.id === 'as-connection') { event.preventDefault(); void saveConnection(event.target); }
    });
    document.addEventListener('languagechange', () => { if (visible()) void switchSurfaceTab(state.tab); });

    Object.assign(window, { initAttackSurfacePage, switchSurfaceTab, startSurfaceRun, openSurfaceRuns, openSurfacePolicy, openSurfaceConnections, closeSurfaceDrawer });
}());
