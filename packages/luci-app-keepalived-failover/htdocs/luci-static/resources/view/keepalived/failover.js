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
	params: [ 'name', 'skip_running_check' ],
	expect: { '': {} },
	reject: true
});

const callFailoverStatus = rpc.declare({
	object: 'keepalived-failover',
	method: 'status'
});

const callFailoverReconcile = rpc.declare({
	object: 'keepalived-failover',
	method: 'reconcile',
	params: [ 'dry_run' ],
	reject: true
});

const ACTION_LABELS = {
	ignore: _('Ignore'),
	start: _('Start'),
	stop: _('Stop'),
	restart: _('Restart (if running)'),
	reload: _('Reload (if running)'),
	start_or_restart: _('Start / Restart')
};

const OUTCOME_LABELS = {
	ok: _('Executed'),
	already_running: _('Already running'),
	already_stopped: _('Already stopped'),
	not_running: _('Skipped (not running)'),
	ignored: _('Ignored'),
	missing: _('Init script missing'),
	invalid_service: _('Invalid service'),
	invalid_action: _('Invalid action'),
	no_target_state: _('No VRRP state'),
	failed: _('Failed'),
	would_start: _('Would start'),
	would_stop: _('Would stop'),
	would_restart: _('Would restart'),
	would_reload: _('Would reload')
};

const RECONCILE_ERRORS = {
	keepalived_not_running: _('Keepalived is not running; stale VRRP state was not applied.'),
	busy: _('Another failover transition is currently in progress. Please try again.'),
	lock_failed: _('Failed to acquire failover lock.'),
	exec_failed: _('Failed to execute failover command.'),
	empty_output: _('Failover command returned no output.'),
	invalid_json: _('Failover command returned invalid JSON.')
};

function hasUnsavedChanges() {
	const localDirty = Boolean(
		document.querySelector('[data-changed="true"]') ||
		(uci.state && (
			(uci.state.creates && uci.state.creates['keepalived-failover'] && Object.keys(uci.state.creates['keepalived-failover']).length) ||
			(uci.state.changes && uci.state.changes['keepalived-failover'] && Object.keys(uci.state.changes['keepalived-failover']).length) ||
			(uci.state.deletes && uci.state.deletes['keepalived-failover'] && Object.keys(uci.state.deletes['keepalived-failover']).length) ||
			(uci.state.reorder && uci.state.reorder['keepalived-failover'])
		))
	);
	if (localDirty)
		return Promise.resolve(true);
	return L.resolveDefault(uci.changes(), {}).then((changes) =>
		Array.isArray(changes['keepalived-failover']) && changes['keepalived-failover'].length > 0
	);
}

function formatVrrpState(status) {
	if (!status)
		return _('UNKNOWN');
	return String(status).replace(/^NOTIFY_/, '');
}

function formatOutcome(outcome) {
	return OUTCOME_LABELS[outcome] || outcome || '-';
}

function addActionValues(o) {
	o.value('ignore', ACTION_LABELS.ignore);
	o.value('start', ACTION_LABELS.start);
	o.value('stop', ACTION_LABELS.stop);
	o.value('restart', ACTION_LABELS.restart);
	o.value('reload', ACTION_LABELS.reload);
	o.value('start_or_restart', ACTION_LABELS.start_or_restart);
	o.rmempty = false;
}

function fetchConfiguredRcStatus(baseRcList) {
	const names = [];
	uci.sections('keepalived-failover', 'service', (sec) => {
		if (sec.service && names.indexOf(sec.service) === -1)
			names.push(sec.service);
	});

	if (!names.length)
		return Promise.resolve(Object.assign({}, baseRcList));

	return Promise.all(names.map((name) => L.resolveDefault(callRcList(name), null)))
		.then((entries) => {
			const merged = Object.assign({}, baseRcList);
			names.forEach((name, idx) => {
				const entry = entries[idx];
				if (entry === null)
					return;
				if (entry[name])
					merged[name] = entry[name];
				else
					delete merged[name];
			});
			return merged;
		});
}

function renderTargetsSummary(targets, keepalivedRunning) {
	const items = [];

	if (keepalivedRunning === false) {
		items.push(E('span', {
			'style': 'display:inline-flex;align-items:center;gap:6px;padding:2px 8px;border-radius:3px;border:1px solid #c62828;color:#c62828;font-weight:bold;font-size:90%;'
		}, _('Keepalived stopped')));
	}

	if (!Array.isArray(targets) || !targets.length) {
		if (!items.length)
			return E('em', {}, _('No active VRRP state reported yet.'));
		return E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;align-items:center;' }, items);
	}

	const stale = (keepalivedRunning === false);
	targets.forEach((t) => {
		const state = formatVrrpState(t.status);
		const color = stale ? '#757575'
			: state === 'MASTER' ? '#2e7d32'
			: state === 'BACKUP' ? '#1565c0'
			: state === 'FAULT' ? '#c62828'
			: '#616161';

		items.push(E('span', {
			'style': 'display:inline-flex;align-items:center;gap:6px;padding:2px 8px;border-radius:3px;border:1px solid #ccc;font-size:90%;%s'.format(
				stale ? 'opacity:0.7;' : '')
		}, [
			E('strong', {}, '%s (%s):'.format(t.name, t.type)),
			E('span', { 'style': 'font-weight:bold;color:%s;'.format(color) },
				stale ? '%s (%s)'.format(state, _('stale')) : state)
		]));
	});

	return E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;align-items:center;' }, items);
}

function renderServiceStatusCell(serviceName, sectionId, rcList, statusData) {
	const parts = [];
	const rcInfo = serviceName ? rcList[serviceName] : null;
	const rawState = (statusData && statusData.sections) ? statusData.sections[sectionId] : null;
	const secState = (rawState && rawState.service === serviceName) ? rawState : null;

	if (!serviceName) {
		parts.push(E('em', {}, '-'));
	} else if (!rcInfo) {
		parts.push(E('span', { 'style': 'color:#c62828;' }, _('Not installed')));
	} else {
		if (typeof rcInfo.running === 'boolean') {
			const isRunning = rcInfo.running;
			parts.push(E('span', {
				'style': 'font-weight:bold;color:%s;'.format(isRunning ? '#2e7d32' : '#757575')
			}, isRunning ? _('Running') : _('Stopped')));
		} else {
			parts.push(E('span', { 'style': 'color:#757575;' }, _('Checking...')));
		}

		const ruleEnabled = uci.get('keepalived-failover', sectionId, 'enabled');
		const onBackup = uci.get('keepalived-failover', sectionId, 'on_backup');
		if (rcInfo.enabled && ruleEnabled !== '0' && onBackup === 'stop') {
			parts.push(E('div', {
				'style': 'font-size:85%;color:#b26a00;cursor:help;',
				'title': _('This service is enabled at boot and will start before Keepalived settles into BACKUP. Consider disabling it in System → Startup.')
			}, _('Boot: enabled')));
		}
	}

	if (secState) {
		const when = secState.time ? new Date(secState.time * 1000).toLocaleTimeString() : '';
		const color = secState.ok === false ? '#c62828' : '#666';
		parts.push(E('div', { 'style': 'font-size:85%;color:%s;'.format(color) },
			'%s: %s (%s)%s'.format(
				formatVrrpState(secState.event),
				secState.action || 'ignore',
				formatOutcome(secState.outcome),
				when ? ' @ ' + when : ''
			)));
	}

	return E('div', {
		'data-failover-status': sectionId,
		'data-failover-service': serviceName || ''
	}, parts);
}

return view.extend({
	load() {
		return Promise.all([
			uci.load('keepalived-failover'),
			L.resolveDefault(uci.load('keepalived'), null),
			L.resolveDefault(callRcList(undefined, true), {}),
			L.resolveDefault(callFailoverStatus(), {})
		]).then(([ , , fastRcList, initialStatus ]) => {
			return fetchConfiguredRcStatus(fastRcList || {}).then((rcList) => [
				rcList,
				initialStatus || {}
			]);
		});
	},

	render([ initialRcList, initialStatus ]) {
		let rcList = initialRcList || {};
		let statusData = initialStatus || {};
		let targetsBox = E('div', { 'id': 'failover-vrrp-targets' },
			renderTargetsSummary(statusData.targets, statusData.keepalived_running));

		const updateLiveStatus = () => {
			return Promise.all([
				fetchConfiguredRcStatus(rcList),
				L.resolveDefault(callFailoverStatus(), {})
			]).then(([ nextRc, nextStatus ]) => {
				rcList = nextRc || rcList;
				statusData = nextStatus || {};

				const box = document.getElementById('failover-vrrp-targets');
				if (box) {
					box.innerHTML = '';
					box.appendChild(renderTargetsSummary(statusData.targets, statusData.keepalived_running));
				}

				document.querySelectorAll('[data-failover-status]').forEach((el) => {
					const sid = el.getAttribute('data-failover-status');
					const svc = uci.get('keepalived-failover', sid, 'service') ||
						el.getAttribute('data-failover-service') || '';
					const next = renderServiceStatusCell(svc, sid, rcList, statusData);
					el.replaceWith(next);
				});
			});
		};

		poll.add(updateLiveStatus, 10);

		const instanceNames = [];
		const groupNames = [];

		uci.sections('keepalived', 'vrrp_instance', (sec) => {
			if (sec.name && instanceNames.indexOf(sec.name) === -1)
				instanceNames.push(sec.name);
		});
		uci.sections('keepalived', 'vrrp_sync_group', (sec) => {
			if (sec.name && groupNames.indexOf(sec.name) === -1)
				groupNames.push(sec.name);
		});

		instanceNames.sort();
		groupNames.sort();

		const serviceNames = Object.keys(rcList)
			.filter((name) => name !== 'keepalived' && rcList[name] && rcList[name].start < 100)
			.sort();

		const m = new form.Map('keepalived-failover', _('Failover Services'),
			_('Manage OpenWrt init services automatically on Keepalived VRRP state transitions. Rules are executed in the order listed below.'));

		const g = m.section(form.NamedSection, 'globals', 'globals', _('General Settings'));
		g.addremove = false;

		let o = g.option(form.Flag, 'enabled', _('Enable Failover Manager'),
			_('Execute configured service actions when Keepalived VRRP transitions occur.'));
		o.default = '1';
		o.rmempty = false;

		o = g.option(form.Flag, 'reverse_on_demote', _('Reverse Order on Demotion'),
			_('Execute rules in reverse order on BACKUP, FAULT, STOP, and Shutdown transitions (useful for dependent service chains).'));
		o.default = '0';
		o.rmempty = false;

		o = g.option(form.DummyValue, '_vrrp_state', _('Current VRRP State'));
		o.renderWidget = () => targetsBox;

		const runReconcile = (dryRun) => {
			const title = dryRun
				? _('Failover Reconciliation (Dry Run)')
				: _('Failover Reconciliation');

			return hasUnsavedChanges().then((hasUnsaved) =>
				callFailoverReconcile(dryRun).then((res) => {
					const lines = [];
					if (hasUnsaved)
						lines.push(E('p', { 'style': 'font-weight:bold;' },
							_('Note: You have unsaved changes. Reconciliation used the currently saved configuration.')));

					if (!res || res.error) {
						const errKey = res ? res.error : null;
						const errMsg = (errKey && RECONCILE_ERRORS[errKey])
							? RECONCILE_ERRORS[errKey]
							: _('Reconciliation failed: %s').format(errKey || _('unknown error'));
						lines.push(E('p', {}, errMsg));
					} else if (res.enabled === false) {
						lines.push(E('p', {}, _('Failover Service Manager is disabled.')));
					} else if (!Array.isArray(res.results) || !res.results.length) {
						lines.push(E('p', {}, _('No enabled failover service rules to reconcile.')));
					} else {
						lines.push(E('ul', {}, res.results.map((r) =>
							E('li', {}, '%s [%s%s]: %s → %s'.format(
								r.service || '-',
								r.target || '-',
								r.event ? ' ' + formatVrrpState(r.event) : '',
								r.action || 'ignore',
								formatOutcome(r.outcome)
							))
						)));
					}

					ui.addNotification(title, lines,
						(res && res.ok !== false && !res.error) ? 'info' : 'warning');

					return dryRun ? null : updateLiveStatus();
				})
			).catch((err) => {
				ui.addNotification(title,
					E('p', {}, _('RPC call failed: %s').format(err.message || err)), 'error');
			});
		};

		const isReadonly = !L.hasViewPermission();
		o = g.option(form.DummyValue, '_reconcile', _('Apply Current State'),
			_('Reconcile saved rules immediately against the current VRRP state without restarting Keepalived, or preview planned actions with Dry Run.'));
		o.renderWidget = () => E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'disabled': isReadonly || null,
				'click': ui.createHandlerFn(this, () => runReconcile(false))
			}, _('Reconcile Now')),
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button',
				'disabled': isReadonly || null,
				'click': ui.createHandlerFn(this, () => runReconcile(true))
			}, _('Dry Run'))
		]);

		const s = m.section(form.GridSection, 'service', _('Managed Services'),
			_('Drag rows to change execution order. Reload and Restart only run if the service is already running, unless "Skip running check" is enabled. Use "Start / Restart" to always start or restart the service.'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;
		s.nodescriptions = true;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.Value, 'service', _('Service'),
			_('OpenWrt init script name under /etc/init.d/.'));
		o.rmempty = false;
		o.placeholder = 'dnsmasq';
		serviceNames.forEach((name) => o.value(name, name));
		o.validate = (section_id, value) => {
			if (!value || value === '.' || value === '..' || !/^[a-zA-Z0-9._-]+$/.test(value))
				return _('Enter a valid init script name (letters, digits, ".", "_", "-").');
			if (value === 'keepalived')
				return _('Keepalived cannot manage itself.');
			return true;
		};

		o = s.option(form.DummyValue, '_status', _('Status'));
		o.modalonly = false;
		o.textvalue = (section_id) => {
			const svc = uci.get('keepalived-failover', section_id, 'service') || '';
			return renderServiceStatusCell(svc, section_id, rcList, statusData);
		};

		o = s.option(form.DummyValue, '_target', _('VRRP Target'));
		o.modalonly = false;
		o.textvalue = (section_id) => {
			const ttype = uci.get('keepalived-failover', section_id, 'target_type') || 'any';
			const tname = uci.get('keepalived-failover', section_id, 'target_name') || '';

			if (ttype === 'instance')
				return tname ? _('Instance: %s').format(tname) : _('Any Instance');
			if (ttype === 'group')
				return tname ? _('Sync Group: %s').format(tname) : _('Any Sync Group');
			return _('Any');
		};

		o = s.option(form.ListValue, 'target_type', _('VRRP Target Type'),
			_('Choose whether this rule reacts to a specific VRRP instance, a sync group, or any transition.'));
		o.value('instance', _('VRRP Instance'));
		o.value('group', _('VRRP Sync Group'));
		o.value('any', _('Any Instance / Group'));
		o.default = 'any';
		o.rmempty = false;
		o.modalonly = true;
		o.write = function(section_id, value) {
			if (value === 'any')
				uci.unset('keepalived-failover', section_id, 'target_name');
			return form.ListValue.prototype.write.call(this, section_id, value);
		};

		o = s.option(form.Value, '_target_instance', _('VRRP Instance'),
			_('Leave empty to match any VRRP instance.'));
		o.ucioption = 'target_name';
		o.depends('target_type', 'instance');
		o.retain = true;
		o.optional = true;
		o.modalonly = true;
		o.placeholder = _('Any instance');
		instanceNames.forEach((name) => o.value(name, name));
		o.cfgvalue = (section_id) => {
			return (uci.get('keepalived-failover', section_id, 'target_type') === 'instance')
				? uci.get('keepalived-failover', section_id, 'target_name')
				: '';
		};

		o = s.option(form.Value, '_target_group', _('VRRP Sync Group'),
			_('Leave empty to match any VRRP sync group.'));
		o.ucioption = 'target_name';
		o.depends('target_type', 'group');
		o.retain = true;
		o.optional = true;
		o.modalonly = true;
		o.placeholder = _('Any sync group');
		groupNames.forEach((name) => o.value(name, name));
		o.cfgvalue = (section_id) => {
			return (uci.get('keepalived-failover', section_id, 'target_type') === 'group')
				? uci.get('keepalived-failover', section_id, 'target_name')
				: '';
		};

		o = s.option(form.ListValue, 'on_master', _('On MASTER'));
		addActionValues(o);
		o.default = 'start';

		o = s.option(form.ListValue, 'on_backup', _('On BACKUP'));
		addActionValues(o);
		o.default = 'stop';

		o = s.option(form.ListValue, 'on_fault', _('On FAULT'));
		addActionValues(o);
		o.default = 'stop';

		o = s.option(form.ListValue, 'on_stop', _('On STOP / Shutdown'),
			_('Action executed when the VRRP instance stops or Keepalived shuts down.'));
		addActionValues(o);
		o.default = 'ignore';
		o.modalonly = true;

		o = s.option(form.Flag, 'skip_running_check', _('Skip running check'),
			_('Enable for oneshot init scripts (such as firewall) that do not stay running as a daemon.'));
		o.default = '0';
		o.modalonly = true;

		return m.render();
	}
});
