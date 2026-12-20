'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';
'require poll';

const callRcList = rpc.declare({
	object: 'rc',
	method: 'list',
	expect: { '': {} }
});

const callSyncStatus = rpc.declare({
	object: 'ha-filesync',
	method: 'status',
	expect: {}
});

const callSyncCheck = rpc.declare({
	object: 'ha-filesync',
	method: 'check',
	params: [ 'id', 'peer' ],
	expect: {}
});

const callSyncRun = rpc.declare({
	object: 'ha-filesync',
	method: 'sync',
	params: [ 'force', 'id', 'peer' ],
	expect: {}
});

const STATUS_META = {
	in_sync: { label: _('In Sync'), color: '#2e7d32' },
	out_of_sync: { label: _('Out of Sync'), color: '#ed6c02' },
	missing_remote: { label: _('Missing on Peer'), color: '#ed6c02' },
	missing_local: { label: _('Missing Locally'), color: '#c62828' },
	type_mismatch: { label: _('Type Mismatch'), color: '#c62828' },
	error: { label: _('Error'), color: '#c62828' }
};

const FORBIDDEN_PATHS = [
	'/',
	'/etc/board.json',
	'/etc/config/ha-filesync',
	'/etc/group',
	'/etc/gshadow',
	'/etc/init.d/ha-filesync',
	'/etc/passwd',
	'/etc/shadow',
	'/etc/uhttpd.key',
	'/usr/bin/ha-filesync',
	'/usr/libexec/rpcd/ha-filesync',
	'/usr/share/ucode/ha_filesync.uc'
];

const FORBIDDEN_PREFIXES = [
	'/dev',
	'/etc/dropbear',
	'/etc/ha-filesync',
	'/proc',
	'/root/.ssh',
	'/sys',
	'/usr/share/ucode/ha_filesync'
];

function isForbiddenPath(norm) {
	if (FORBIDDEN_PATHS.indexOf(norm) !== -1)
		return true;
	for (let i = 0; i < FORBIDDEN_PATHS.length; i++) {
		const fp = FORBIDDEN_PATHS[i];
		if (fp !== '/' && fp.startsWith(norm + '/'))
			return true;
	}
	for (let i = 0; i < FORBIDDEN_PREFIXES.length; i++) {
		const pref = FORBIDDEN_PREFIXES[i];
		if (norm === pref || norm.startsWith(pref + '/') || pref.startsWith(norm + '/'))
			return true;
	}
	return false;
}

function hasUnsavedChanges() {
	const localDirty = Boolean(
		document.querySelector('[data-changed="true"]') ||
		(uci.state && (
			(uci.state.changes && uci.state.changes['ha-filesync'] && Object.keys(uci.state.changes['ha-filesync']).length) ||
			(uci.state.deletes && uci.state.deletes['ha-filesync'] && Object.keys(uci.state.deletes['ha-filesync']).length) ||
			(uci.state.reorder && uci.state.reorder['ha-filesync'])
		))
	);
	if (localDirty)
		return Promise.resolve(true);
	return L.resolveDefault(uci.changes(), {}).then((changes) =>
		Array.isArray(changes['ha-filesync']) && changes['ha-filesync'].length > 0
	);
}

function formatTime(ts) {
	if (!ts)
		return '';
	return new Date(ts * 1000).toLocaleString();
}

function renderPeersSummary(statusData) {
	const peers = (statusData && statusData.sender && statusData.sender.peers) || {};
	const peerIds = Object.keys(peers);

	if (!peerIds.length)
		return E('em', {}, _('No peers checked yet. Configure peers in Settings & Peers and click Check Status.'));

	return E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;' },
		peerIds.map((pid) => {
			const p = peers[pid];
			const ok = p.ok !== false;
			const color = ok ? '#2e7d32' : '#c62828';
			const text = ok
				? _('OK') + (p.checked_at ? ' (%s)'.format(new Date(p.checked_at * 1000).toLocaleTimeString()) : '')
				: (p.error || _('File error'));

			return E('span', {
				'style': 'display:inline-flex;align-items:center;gap:6px;padding:2px 8px;border-radius:3px;border:1px solid #ccc;font-size:90%;'
			}, [
				E('strong', {}, '%s (%s):'.format(p.name || pid, p.address || '-')),
				E('span', { 'style': 'font-weight:bold;color:%s;'.format(color) }, text)
			]);
		})
	);
}

function renderFileStatusCell(sectionId, statusData) {
	const fstate = (statusData && statusData.sender && statusData.sender.files)
		? statusData.sender.files[sectionId]
		: null;

	const peers = (fstate && fstate.peers) ? fstate.peers : {};
	const peerIds = Object.keys(peers);

	if (!peerIds.length) {
		return E('div', { 'data-filesync-status': sectionId }, [
			E('em', { 'style': 'color:#757575;' }, _('Not checked'))
		]);
	}

	const rows = peerIds.map((pid) => {
		const fp = peers[pid];
		const meta = STATUS_META[fp.status] || { label: fp.status || _('Unknown'), color: '#757575' };
		let badgeText = meta.label;
		if (fp.status === 'out_of_sync' && fp.changed_count > 0 && fstate && fstate.type === 'dir')
			badgeText = '%s (%d)'.format(meta.label, fp.changed_count);

		const line = [
			E('strong', {}, (fp.peer_name || pid) + ': '),
			E('span', { 'style': 'font-weight:bold;color:%s;'.format(meta.color) }, badgeText)
		];

		if (fp.error)
			line.push(E('span', { 'style': 'color:#c62828;font-size:85%;' }, ' (%s)'.format(fp.error)));

		const details = [];
		if (fp.synced_at)
			details.push(_('Synced: %s').format(new Date(fp.synced_at * 1000).toLocaleTimeString()));
		else if (fp.checked_at)
			details.push(_('Checked: %s').format(new Date(fp.checked_at * 1000).toLocaleTimeString()));

		if (fp.service_result && fp.service_result.service) {
			const sr = fp.service_result;
			details.push('%s: %s (%s)'.format(sr.service, sr.action || 'none', sr.outcome || '-'));
		}

		const children = [ E('div', {}, line) ];
		if (details.length)
			children.push(E('div', { 'style': 'font-size:85%;color:#666;' }, details.join(' · ')));

		return E('div', { 'style': 'margin-bottom:2px;' }, children);
	});

	return E('div', { 'data-filesync-status': sectionId }, rows);
}

function summarizeSyncResponse(title, res, hasUnsaved) {
	const lines = [];
	if (hasUnsaved)
		lines.push(E('p', { 'style': 'font-weight:bold;' },
			_('Note: You have unsaved changes. Operation ran against the currently saved configuration.')));

	if (!res || res.error) {
		const msg = (res && res.error === 'busy')
			? _('Another sync operation is already in progress. Please try again in a moment.')
			: _('Operation failed: %s').format(res ? res.error : _('unknown error'));
		lines.push(E('p', {}, msg));
		ui.addNotification(title, lines, res && res.error === 'busy' ? 'warning' : 'error');
		return;
	}

	if (res.enabled === false) {
		lines.push(E('p', {}, _('HA File Sync is disabled.')));
		ui.addNotification(title, lines, 'warning');
		return;
	}

	const peers = res.peers || {};
	const peerIds = Object.keys(peers);
	if (!peerIds.length) {
		lines.push(E('p', {}, _('No enabled peers configured.')));
		ui.addNotification(title, lines, 'warning');
		return;
	}

	lines.push(E('ul', {}, peerIds.map((pid) => {
		const p = peers[pid];
		if (!p.ok)
			return E('li', {}, '%s: %s'.format(p.name || pid, p.error || _('One or more files failed')));

		const extras = [];
		if (res.mode === 'sync')
			extras.push(_('%d item(s) synced').format(p.synced_count || 0));
		else
			extras.push(_('status checked'));

		if (Array.isArray(p.services) && p.services.length) {
			extras.push(p.services.map((s) =>
				'%s %s (%s)'.format(s.service, s.action, s.outcome)).join(', '));
		}

		return E('li', {}, '%s: %s'.format(p.name || pid, extras.join(' · ')));
	})));

	ui.addNotification(title, lines, res.ok ? 'info' : 'warning');
}

function renderReceiverHistoryTable(statusData) {
	const history = (statusData && statusData.receiver && Array.isArray(statusData.receiver.history))
		? statusData.receiver.history
		: [];

	const table = E('table', { 'class': 'table', 'id': 'filesync-receiver-history' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Time')),
			E('th', { 'class': 'th' }, _('Result')),
			E('th', { 'class': 'th' }, _('Applied Paths')),
			E('th', { 'class': 'th' }, _('Service Actions'))
		])
	]);

	if (!history.length) {
		table.appendChild(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td', 'colspan': '4' }, E('em', {}, _('No files received yet.')))
		]));
		return table;
	}

	history.forEach((ev) => {
		const filesText = Array.isArray(ev.files) && ev.files.length
			? ev.files.map((f) => f.type === 'dir' ? '%s/'.format(f.path) : f.path).join(', ')
			: '-';

		const svcsText = Array.isArray(ev.services) && ev.services.length
			? ev.services.map((s) => '%s: %s (%s)'.format(s.service, s.action, s.outcome)).join(', ')
			: '-';

		table.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, formatTime(ev.time)),
			E('td', { 'class': 'td' }, E('span', {
				'style': 'font-weight:bold;color:%s;'.format(ev.ok ? '#2e7d32' : '#c62828')
			}, ev.ok ? _('OK') : _('Failed'))),
			E('td', { 'class': 'td' }, filesText),
			E('td', { 'class': 'td' }, svcsText)
		]));
	});

	return table;
}

return view.extend({
	load() {
		return Promise.all([
			uci.load('ha-filesync'),
			L.resolveDefault(callRcList(), {}),
			L.resolveDefault(callSyncStatus(), {})
		]);
	},

	render([ , initialRcList, initialStatus ]) {
		const rcList = initialRcList || {};
		let statusData = initialStatus || {};

		const role = uci.get('ha-filesync', 'globals', 'role') || statusData.role || 'sender';

		if (role === 'receiver') {
			const renderEnabledBadge = (st) => {
				const on = st.enabled !== false;
				return E('span', { 'style': 'font-weight:bold;color:%s;'.format(on ? '#2e7d32' : '#c62828') },
					on ? _('Enabled') : _('Disabled'));
			};

			const container = E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, _('HA File Sync — Receiver Status')),
				E('div', { 'class': 'cbi-map-descr' },
					_('This device is configured as a Receiver. Files are pushed from the Sender over SSH. Manage authorized keys and role in Settings & Peers.')),
				E('div', { 'class': 'cbi-section' }, [
					E('div', { 'class': 'cbi-section-node' }, [
						E('div', { 'class': 'cbi-value' }, [
							E('label', { 'class': 'cbi-value-title' }, _('Status')),
							E('div', { 'class': 'cbi-value-field', 'id': 'filesync-recv-enabled' },
								renderEnabledBadge(statusData))
						]),
						E('div', { 'class': 'cbi-value' }, [
							E('label', { 'class': 'cbi-value-title' }, _('Authorized Sender Keys')),
							E('div', { 'class': 'cbi-value-field', 'id': 'filesync-recv-keys' },
								String(statusData.authorized_key_count || 0))
						]),
						E('div', { 'class': 'cbi-value' }, [
							E('label', { 'class': 'cbi-value-title' }, _('Allow Post-Sync Service Reloads')),
							E('div', { 'class': 'cbi-value-field', 'id': 'filesync-recv-reload' },
								statusData.allow_service_reload !== false ? _('Yes') : _('No'))
						])
					])
				]),
				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Recent Sync Activity')),
					renderReceiverHistoryTable(statusData)
				])
			]);

			poll.add(() => {
				return L.resolveDefault(callSyncStatus(), null).then((next) => {
					if (!next)
						return;
					statusData = next;
					const enEl = document.getElementById('filesync-recv-enabled');
					if (enEl) {
						enEl.innerHTML = '';
						enEl.appendChild(renderEnabledBadge(statusData));
					}
					const keysEl = document.getElementById('filesync-recv-keys');
					if (keysEl)
						keysEl.textContent = String(statusData.authorized_key_count || 0);
					const relEl = document.getElementById('filesync-recv-reload');
					if (relEl)
						relEl.textContent = statusData.allow_service_reload !== false ? _('Yes') : _('No');
					const oldTbl = document.getElementById('filesync-receiver-history');
					if (oldTbl)
						oldTbl.replaceWith(renderReceiverHistoryTable(statusData));
				});
			}, 10);

			this.handleSave = null;
			this.handleSaveApply = null;
			this.handleReset = null;
			return container;
		}

		if (!uci.get('ha-filesync', 'globals'))
			uci.add('ha-filesync', 'globals', 'globals');

		const refreshStatus = () => {
			return L.resolveDefault(callSyncStatus(), null).then((next) => {
				if (!next)
					return;
				statusData = next;

				const pbox = document.getElementById('filesync-peers-summary');
				if (pbox) {
					pbox.innerHTML = '';
					pbox.appendChild(renderPeersSummary(statusData));
				}

				document.querySelectorAll('[data-filesync-status]').forEach((el) => {
					const sid = el.getAttribute('data-filesync-status');
					el.replaceWith(renderFileStatusCell(sid, statusData));
				});
			});
		};

		const runSyncAction = (btn, label, fn) => {
			btn.disabled = true;
			return hasUnsavedChanges().then((hasUnsaved) =>
				fn().then((res) => {
					summarizeSyncResponse(label, res, hasUnsaved);
					return refreshStatus();
				})
			).catch((err) => {
				ui.addNotification(label,
					E('p', {}, _('RPC call failed: %s').format(err.message || err)), 'error');
			}).finally(() => {
				btn.disabled = false;
			});
		};

		poll.add(refreshStatus, 15);

		const serviceNames = Object.keys(rcList)
			.filter((name) => rcList[name] && typeof rcList[name].start === 'number' && rcList[name].start < 100)
			.sort();

		const m = new form.Map('ha-filesync', _('HA File Sync — Files & Status'),
			_('Manage files and directories synchronized from this Sender to configured Peers.'));

		const bar = m.section(form.NamedSection, 'globals', 'globals', _('Sync Overview'));
		bar.anonymous = false;
		bar.addremove = false;

		let o = bar.option(form.DummyValue, '_peer_status', _('Peer Status'));
		o.renderWidget = () => E('div', { 'id': 'filesync-peers-summary' },
			renderPeersSummary(statusData));

		o = bar.option(form.DummyValue, '_toolbar', _('Bulk Actions'));
		o.renderWidget = () => {
			const checkBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': (ev) => runSyncAction(ev.currentTarget, _('Check Sync Status'), () => callSyncCheck(null, null))
			}, _('Check Status'));

			const syncBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'click': (ev) => runSyncAction(ev.currentTarget, _('Sync Changed Files'), () => callSyncRun(false, null, null))
			}, _('Sync Changed'));

			const forceBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-apply',
				'click': (ev) => runSyncAction(ev.currentTarget, _('Force Sync All'), () => callSyncRun(true, null, null))
			}, _('Force Sync All'));

			return E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;' }, [
				checkBtn, syncBtn, forceBtn
			]);
		};

		const s = m.section(form.GridSection, 'file', _('Managed Files & Directories'),
			_('Add individual files (e.g. /etc/config/dhcp) or directories (e.g. /etc/wireguard). Post-sync service reloads only run when the service is already running on the Receiver unless "Skip running check" is enabled.'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;
		s.nodescriptions = true;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.Value, 'path', _('Path'),
			_('Absolute path to a file or directory to synchronize.'));
		o.rmempty = false;
		o.placeholder = '/etc/config/dhcp';
		o.validate = (section_id, value) => {
			if (!value || !value.startsWith('/'))
				return _('Path must be an absolute path starting with "/".');
			const parts = value.split('/');
			if (parts.indexOf('..') !== -1 || parts.indexOf('.') !== -1)
				return _('Path must not contain "." or ".." segments.');
			const norm = value.replace(/\/+/g, '/').replace(/\/$/, '') || '/';
			if (isForbiddenPath(norm))
				return _('Synchronizing this system path or parent directory is not allowed.');
			return true;
		};

		o = s.option(form.DummyValue, '_service_summary', _('Post-Sync Service'));
		o.modalonly = false;
		o.textvalue = (section_id) => {
			const svc = uci.get('ha-filesync', section_id, 'service') || '';
			const act = uci.get('ha-filesync', section_id, 'service_action') || 'none';
			if (!svc || act === 'none')
				return '-';
			return '%s (%s)'.format(svc, act);
		};

		o = s.option(form.DummyValue, '_sync_status', _('Sync Status'));
		o.modalonly = false;
		o.textvalue = (section_id) => renderFileStatusCell(section_id, statusData);

		o = s.option(form.DummyValue, '_row_action', _('Sync'));
		o.modalonly = false;
		o.textvalue = (section_id) => {
			const runRow = (btn, force) => {
				const path = uci.get('ha-filesync', section_id, 'path') || section_id;
				const label = (force ? _('Force Sync: %s') : _('Sync: %s')).format(path);
				return runSyncAction(btn, label, () => callSyncRun(force, section_id, null));
			};

			return E('div', { 'style': 'display:flex;gap:4px;white-space:nowrap;' }, [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action',
					'title': _('Sync this entry if changed'),
					'click': (ev) => runRow(ev.currentTarget, false)
				}, _('Sync')),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-apply',
					'title': _('Force overwrite and trigger post-sync service action'),
					'click': (ev) => runRow(ev.currentTarget, true)
				}, _('Force'))
			]);
		};

		o = s.option(form.Flag, 'delete_extra', _('Delete extra files in directory'),
			_('For directory entries only: remove files on the Receiver that no longer exist on the Sender.'));
		o.default = '0';
		o.modalonly = true;

		o = s.option(form.DynamicList, 'exclude', _('Exclude Patterns'),
			_('For directory entries only: glob exclude patterns (e.g. *.pid, *.sock, local.conf, cache/).'));
		o.placeholder = '*.pid';
		o.optional = true;
		o.modalonly = true;
		o.validate = (section_id, value) => {
			if (!value)
				return true;
			if (/[\r\n]/.test(value))
				return _('Exclude pattern must be a single line.');
			return true;
		};

		o = s.option(form.Value, 'service', _('Service to Reload / Restart'),
			_('Optional OpenWrt init script under /etc/init.d/ to trigger on the Receiver when this entry changes.'));
		o.optional = true;
		o.modalonly = true;
		o.value('', _('-- None --'));
		serviceNames.forEach((name) => o.value(name, name));
		o.validate = (section_id, value) => {
			if (!value)
				return true;
			if (value === '.' || value === '..' || !/^[a-zA-Z0-9._-]+$/.test(value))
				return _('Enter a valid init script name.');
			return true;
		};

		o = s.option(form.ListValue, 'service_action', _('Post-Sync Action'),
			_('Action executed on the Receiver after this entry is synced.'));
		o.value('none', _('None'));
		o.value('reload', _('Reload (if running)'));
		o.value('restart', _('Restart (if running)'));
		o.default = 'none';
		o.modalonly = true;

		o = s.option(form.Flag, 'skip_running_check', _('Skip running check'),
			_('Enable for oneshot init scripts (such as firewall) that do not run as a background daemon.'));
		o.default = '0';
		o.modalonly = true;
		o.depends('service_action', 'reload');
		o.depends('service_action', 'restart');

		return m.render();
	}
});
