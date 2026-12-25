'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';
'require dom';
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

const SERVICE_NAME_RE = /^[a-zA-Z0-9._-]+$/;

function isValidServiceName(name) {
	return Boolean(name && name !== '.' && name !== '..' && SERVICE_NAME_RE.test(name));
}

function parseServiceSpec(raw) {
	if (typeof(raw) !== 'string')
		return null;
	const parts = raw.trim().split(':');
	if (parts.length !== 2 && parts.length !== 3)
		return null;
	const service = parts[0].trim();
	const action = parts[1].trim();
	if (!isValidServiceName(service))
		return null;
	if (action !== 'reload' && action !== 'restart')
		return null;
	let skip_running_check = false;
	if (parts.length === 3) {
		if (parts[2].trim() !== 'always')
			return null;
		skip_running_check = true;
	}
	return { service, action, skip_running_check };
}

function formatServiceSpec(entry) {
	return entry.skip_running_check
		? '%s:%s:always'.format(entry.service, entry.action)
		: '%s:%s'.format(entry.service, entry.action);
}

const ServiceListWidget = ui.AbstractElement.extend({
	__init__(items, choices, options) {
		this.choices = choices || {};
		this.options = options || {};
		this.rows = [];
		this.initialItems = L.toArray(items).map(parseServiceSpec).filter(Boolean);
		this.validState = true;
		this.validationError = '';
	},

	render() {
		const frameEl = E('div', {
			'id': this.options.id,
			'class': 'cbi-value-field-services',
			'style': 'display:flex;flex-direction:column;gap:6px;width:100%;'
		});
		this.node = frameEl;
		this.rowsContainer = E('div', { 'style': 'display:flex;flex-direction:column;gap:6px;' });
		this.emptyEl = E('div', { 'style': 'color:#757575;font-size:90%;font-style:italic;' },
			_('No post-sync services configured.'));
		this.errorEl = E('div', { 'style': 'color:#c62828;font-size:85%;display:none;' });

		const addBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'disabled': this.options.disabled ? '' : null,
			'click': () => {
				this.addRow({ service: '', action: 'reload', skip_running_check: false });
				this.markChanged(false);
			}
		}, _('Add Service'));

		frameEl.appendChild(this.rowsContainer);
		frameEl.appendChild(this.emptyEl);
		frameEl.appendChild(this.errorEl);
		frameEl.appendChild(E('div', {}, [ addBtn ]));

		this.vfunc = () => this.validateRows(true);
		this.setValue(this.initialItems);
		dom.bindClassInstance(frameEl, this);
		return frameEl;
	},

	updateEmptyState() {
		if (this.emptyEl)
			this.emptyEl.style.display = this.rows.length ? 'none' : '';
	},

	addRow(entry) {
		const combo = new ui.Combobox(entry.service || '', this.choices, {
			select_placeholder: _('-- Select service --'),
			custom_placeholder: _('-- custom --'),
			disabled: this.options.disabled
		});
		const comboNode = combo.render();
		comboNode.style.minWidth = '160px';
		comboNode.style.flex = '1 1 160px';

		const actionSelect = E('select', {
			'class': 'cbi-input-select',
			'style': 'width:auto;min-width:105px;',
			'disabled': this.options.disabled ? '' : null
		}, [
			E('option', { 'value': 'reload' }, _('Reload')),
			E('option', { 'value': 'restart' }, _('Restart'))
		]);
		actionSelect.value = (entry.action === 'restart') ? 'restart' : 'reload';

		const skipInput = E('input', {
			'type': 'checkbox',
			'disabled': this.options.disabled ? '' : null
		});
		skipInput.checked = !!entry.skip_running_check;

		const skipLabel = E('label', {
			'style': 'display:inline-flex;align-items:center;gap:4px;white-space:nowrap;margin:0;font-weight:normal;',
			'title': _('Run even if the service is not currently running (e.g. oneshot init scripts like firewall).')
		}, [ skipInput, E('span', {}, _('Skip running check')) ]);

		const rowObj = { combo, comboNode, actionSelect, skipInput, rowEl: null };

		const removeBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-remove',
			'title': _('Remove service'),
			'disabled': this.options.disabled ? '' : null,
			'click': () => {
				const idx = this.rows.indexOf(rowObj);
				if (idx !== -1)
					this.rows.splice(idx, 1);
				rowObj.rowEl.remove();
				this.updateEmptyState();
				this.markChanged(true);
			}
		}, '×');

		const rowEl = E('div', {
			'style': 'display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:6px;border:1px solid #d0d0d0;border-radius:3px;'
		}, [ comboNode, actionSelect, skipLabel, removeBtn ]);
		rowObj.rowEl = rowEl;

		comboNode.addEventListener('widget-change', (ev) => {
			ev.stopPropagation();
			this.markChanged(true);
		});
		actionSelect.addEventListener('change', () => this.markChanged(true));
		skipInput.addEventListener('change', () => this.markChanged(true));

		this.rows.push(rowObj);
		this.rowsContainer.appendChild(rowEl);
		this.updateEmptyState();
	},

	markChanged(showErrors) {
		if (this.node) {
			this.node.setAttribute('data-changed', 'true');
			this.validateRows(showErrors);
			this.node.dispatchEvent(new CustomEvent('widget-change', { bubbles: true }));
			this.node.dispatchEvent(new CustomEvent('widget-update', { bubbles: true }));
		}
	},

	validateRows(showErrors) {
		const seen = {};
		let firstErr = '';

		this.rows.forEach((row) => {
			const name = (row.combo.getValue() || '').trim();
			let err = '';
			if (!name)
				err = _('Select or enter a service name for each row.');
			else if (!isValidServiceName(name))
				err = _('Invalid init script name "%s".').format(name);
			else if (seen[name])
				err = _('Duplicate service "%s".').format(name);
			else
				seen[name] = true;

			if (err && !firstErr)
				firstErr = err;

			if (showErrors && err) {
				row.comboNode.classList.add('cbi-input-invalid');
				row.comboNode.setAttribute('data-tooltip', err);
				row.comboNode.setAttribute('data-tooltip-style', 'error');
			} else {
				row.comboNode.classList.remove('cbi-input-invalid');
				row.comboNode.removeAttribute('data-tooltip');
				row.comboNode.removeAttribute('data-tooltip-style');
			}
		});

		this.validState = !firstErr;
		this.validationError = firstErr;

		if (this.errorEl) {
			if (showErrors && firstErr) {
				this.errorEl.textContent = firstErr;
				this.errorEl.style.display = '';
			} else {
				this.errorEl.textContent = '';
				this.errorEl.style.display = 'none';
			}
		}

		if (this.node) {
			this.node.dispatchEvent(new CustomEvent(
				this.validState ? 'validation-success' : 'validation-failure',
				{ bubbles: true }
			));
		}

		return this.validState;
	},

	isValid() {
		return this.validateRows(true);
	},

	getValue() {
		const out = [];
		this.rows.forEach((row) => {
			const service = (row.combo.getValue() || '').trim();
			const action = (row.actionSelect.value === 'restart') ? 'restart' : 'reload';
			const skip_running_check = !!row.skipInput.checked;
			if (service)
				out.push(formatServiceSpec({ service, action, skip_running_check }));
		});
		return out;
	},

	setValue(val) {
		this.rows = [];
		if (this.rowsContainer)
			this.rowsContainer.innerHTML = '';
		const items = L.toArray(val).map((item) =>
			(typeof(item) === 'string') ? parseServiceSpec(item) : item
		).filter((e) => e && e.service);
		items.forEach((entry) => this.addRow(entry));
		this.updateEmptyState();
		this.validateRows(false);
	}
});

const CBIServiceList = form.Value.extend({
	__name__: 'CBI.ServiceList',

	__init__(...args) {
		this.super('__init__', args);
		this.choices = {};
	},

	setChoices(names) {
		this.choices = {};
		(names || []).forEach((name) => {
			this.choices[name] = name;
		});
	},

	renderWidget(section_id, option_index, cfgvalue) {
		const widget = new ServiceListWidget(L.toArray(cfgvalue), this.choices, {
			id: this.cbid(section_id),
			disabled: (this.readonly != null) ? this.readonly : this.map.readonly
		});
		return widget.render();
	}
});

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

		if (Array.isArray(fp.service_results) && fp.service_results.length) {
			fp.service_results.forEach((sr) => {
				if (sr && sr.service)
					details.push('%s: %s (%s)'.format(sr.service, sr.action || '-', sr.outcome || '-'));
			});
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
			_('Add individual files (e.g. /etc/config/dhcp) or directories (e.g. /etc/wireguard). Configure one or more post-sync services per entry with independent reload/restart action and running check.'));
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

		o = s.option(form.DummyValue, '_service_summary', _('Post-Sync Services'));
		o.modalonly = false;
		o.textvalue = (section_id) => {
			const specs = L.toArray(uci.get('ha-filesync', section_id, 'service'))
				.map(parseServiceSpec)
				.filter(Boolean);
			if (!specs.length)
				return '-';
			return E('div', { 'style': 'display:flex;flex-direction:column;gap:2px;' },
				specs.map((sp) => E('div', {},
					sp.skip_running_check
						? '%s (%s, %s)'.format(sp.service, sp.action, _('always'))
						: '%s (%s)'.format(sp.service, sp.action)
				))
			);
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

		o = s.option(CBIServiceList, 'service', _('Post-Sync Services'),
			_('Optional OpenWrt init scripts under /etc/init.d/ to trigger on the Receiver when this entry changes. Each service has its own action and running check setting.'));
		o.optional = true;
		o.rmempty = true;
		o.modalonly = true;
		o.setChoices(serviceNames);

		return m.render();
	}
});
