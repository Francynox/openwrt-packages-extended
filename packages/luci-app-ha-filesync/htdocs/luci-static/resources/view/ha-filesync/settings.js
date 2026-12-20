'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';
'require network';

const callSyncStatus = rpc.declare({
	object: 'ha-filesync',
	method: 'status',
	expect: {}
});

const callTestPeer = rpc.declare({
	object: 'ha-filesync',
	method: 'test_peer',
	params: [ 'peer' ],
	expect: {}
});

const callResetHost = rpc.declare({
	object: 'ha-filesync',
	method: 'reset_host',
	params: [ 'peer' ],
	expect: {}
});

const callKeygen = rpc.declare({
	object: 'ha-filesync',
	method: 'keygen',
	params: [ 'force' ],
	expect: {}
});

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

return view.extend({
	load() {
		return Promise.all([
			uci.load('ha-filesync'),
			L.resolveDefault(network.getHostHints(), null),
			L.resolveDefault(callSyncStatus(), {})
		]);
	},

	render([ , hosts, initialStatus ]) {
		let statusData = initialStatus || {};

		if (!uci.get('ha-filesync', 'globals'))
			uci.add('ha-filesync', 'globals', 'globals');

		const m = new form.Map('ha-filesync', _('HA File Sync — Settings & Peers'),
			_('Configure this device as a Sender or Receiver, manage SSH keys, and configure target peers.'));

		const g = m.section(form.NamedSection, 'globals', 'globals', _('General Settings'));
		g.anonymous = false;
		g.addremove = false;

		let o = g.option(form.Flag, 'enabled', _('Enable HA File Sync'));
		o.default = '1';
		o.rmempty = false;

		let roleOpt = g.option(form.ListValue, 'role', _('Role'),
			_('Set to Sender on the primary router and Receiver on backup router(s).'));
		roleOpt.value('sender', _('Sender (Primary)'));
		roleOpt.value('receiver', _('Receiver (Backup)'));
		roleOpt.default = 'sender';
		roleOpt.rmempty = false;

		o = g.option(form.Value, 'sync_interval', _('Periodic Sync Interval (seconds)'),
			_('Automatically check and sync changed files on this interval. Set to 0 for manual sync only.'));
		o.datatype = 'uinteger';
		o.default = '600';
		o.rmempty = false;
		o.depends('role', 'sender');

		o = g.option(form.Value, 'ssh_timeout', _('SSH Timeout (seconds)'));
		o.datatype = 'range(3,120)';
		o.default = '10';
		o.rmempty = false;
		o.depends('role', 'sender');

		o = g.option(form.Value, 'ssh_key', _('SSH Private Key Path'),
			_('Path to the Dropbear/OpenSSH private key used to connect to Receivers.'));
		o.default = '/etc/ha-filesync/id_ed25519';
		o.rmempty = false;
		o.depends('role', 'sender');

		o = g.option(form.DummyValue, '_pubkey', _('Sender Public Key'),
			_('Copy this public key and add it to the Authorized Sender Public Keys list on each Receiver.'));
		o.depends('role', 'sender');
		o.renderWidget = () => {
			const textarea = E('textarea', {
				'id': 'filesync-pubkey-text',
				'class': 'cbi-input-textarea',
				'readonly': 'readonly',
				'rows': '3',
				'placeholder': _('No SSH key generated yet. Click "Generate SSH Key" below.'),
				'style': 'width:100%;font-family:monospace;font-size:85%;'
			}, statusData.public_key || '');

			const runKeygen = (btn, force) => {
				if (force && !window.confirm(_('Overwrite the existing SSH key? You will need to update the public key on all Receivers.')))
					return;
				btn.disabled = true;
				return hasUnsavedChanges().then((hasUnsaved) =>
					callKeygen(force).then((res) => {
						const lines = [];
						if (hasUnsaved)
							lines.push(E('p', { 'style': 'font-weight:bold;' },
								_('Note: You have unsaved changes. Key generation used the currently saved SSH key path.')));
						if (res && res.ok && res.public_key) {
							statusData.public_key = res.public_key;
							textarea.value = res.public_key;
							lines.push(E('p', {}, res.created
								? _('Generated new SSH key at %s. Copy the public key to your Receiver(s).').format(res.path)
								: _('Loaded existing SSH public key from %s.').format(res.path)));
							ui.addNotification(_('SSH Key'), lines, 'info');
						} else {
							lines.push(E('p', {}, _('Failed to generate SSH key: %s').format(res ? res.error : _('unknown error'))));
							ui.addNotification(_('SSH Key'), lines, 'error');
						}
					})
				).catch((err) => {
					ui.addNotification(_('SSH Key'),
						E('p', {}, _('RPC call failed: %s').format(err.message || err)), 'error');
				}).finally(() => {
					btn.disabled = false;
				});
			};

			const fallbackCopy = () => {
				textarea.focus();
				textarea.select();
				try {
					if (!document.execCommand('copy'))
						throw new Error('copy_failed');
					ui.addNotification(null, E('p', {}, _('Public key copied to clipboard.')), 'info');
				} catch (e) {
					ui.addNotification(null, E('p', {}, _('Select and copy the public key manually.')), 'warning');
				}
			};

			const copyBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': () => {
					if (!statusData.public_key)
						return;
					if (navigator.clipboard && navigator.clipboard.writeText) {
						navigator.clipboard.writeText(statusData.public_key).then(() => {
							ui.addNotification(null, E('p', {}, _('Public key copied to clipboard.')), 'info');
						}).catch(fallbackCopy);
					} else {
						fallbackCopy();
					}
				}
			}, _('Copy'));

			const genBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'click': (ev) => runKeygen(ev.currentTarget, false)
			}, _('Generate SSH Key'));

			const regenBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-reset',
				'click': (ev) => runKeygen(ev.currentTarget, true)
			}, _('Regenerate Key'));

			return E('div', {}, [
				textarea,
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;margin-top:6px;' }, [
					copyBtn, genBtn, regenBtn
				])
			]);
		};

		o = g.option(form.Flag, 'allow_service_reload', _('Allow Post-Sync Service Reloads'),
			_('Allow the Sender to request safe reload/restart of running services after syncing files.'));
		o.default = '1';
		o.rmempty = false;
		o.depends('role', 'receiver');

		o = g.option(form.DynamicList, 'authorized_key', _('Authorized Sender Public Keys'),
			_('Paste each Sender SSH public key here. Keys are written to Dropbear/OpenSSH authorized_keys restricted to ha-filesync agent only.'));
		o.placeholder = 'ssh-ed25519 AAAA...';
		o.depends('role', 'receiver');
		o.validate = (section_id, value) => {
			if (!value)
				return true;
			const v = value.trim();
			if (!/^(ssh-|ecdsa-|sk-)/.test(v))
				return _('Key must start with a valid SSH key type (e.g. "ssh-ed25519 ...").');
			if (/[\r\n]/.test(v))
				return _('Key must be a single line.');
			return true;
		};

		const p = m.section(form.GridSection, 'peer', _('Sync Peers'),
			_('Receiver routers that this Sender pushes files to. Used only when Role is set to Sender.'));
		p.anonymous = true;
		p.addremove = true;
		p.sortable = true;
		p.nodescriptions = true;

		o = p.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;

		o = p.option(form.Value, 'name', _('Name'));
		o.rmempty = false;
		o.placeholder = 'backup-router';

		o = p.option(form.Value, 'address', _('Address'));
		o.rmempty = false;
		o.datatype = 'host';
		o.placeholder = '192.168.1.2';
		const hostMap = (hosts && hosts.hosts) || {};
		for (const mac in hostMap) {
			const addrs = hostMap[mac] && hostMap[mac].ipaddrs;
			if (!Array.isArray(addrs))
				continue;
			addrs.forEach((ip) => o.value(ip, ip));
		}

		o = p.option(form.Value, 'ssh_port', _('SSH Port'));
		o.datatype = 'range(1,65535)';
		o.default = '22';
		o.rmempty = false;

		o = p.option(form.Value, 'ssh_user', _('SSH User'));
		o.default = 'root';
		o.rmempty = false;
		o.modalonly = true;
		o.validate = (section_id, value) => {
			if (!value || !/^[a-zA-Z0-9._-]+$/.test(value) || value.startsWith('-'))
				return _('Enter a valid SSH username.');
			return true;
		};

		o = p.option(form.DummyValue, '_test', _('Connection'));
		o.modalonly = false;
		o.textvalue = (section_id) => {
			const testBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': (ev) => {
					const btn = ev.currentTarget;
					const pname = uci.get('ha-filesync', section_id, 'name') || section_id;
					btn.disabled = true;

					return hasUnsavedChanges().then((hasUnsaved) =>
						callTestPeer(section_id).then((res) => {
							const lines = [];
							if (hasUnsaved)
								lines.push(E('p', { 'style': 'font-weight:bold;' },
									_('Note: You have unsaved changes. Save & Apply first if you modified this peer.')));

							if (res && res.ok) {
								lines.push(E('p', {}, _('Connected to %s (role: %s, version: %s, enabled: %s).').format(
									res.hostname || pname,
									res.role || '-',
									res.version || '-',
									res.enabled ? _('yes') : _('no')
								)));
								if (res.role !== 'receiver')
									lines.push(E('p', { 'style': 'color:#c62828;font-weight:bold;' },
										_('Warning: Remote peer is not configured with Role = Receiver!')));
								ui.addNotification(_('Peer Test: %s').format(pname), lines,
									res.role === 'receiver' && res.enabled ? 'info' : 'warning');
							} else {
								lines.push(E('p', {}, _('Connection failed: %s').format(
									(res && (res.detail || res.error)) || _('unknown error'))));
								ui.addNotification(_('Peer Test: %s').format(pname), lines, 'error');
							}
						})
					).catch((err) => {
						ui.addNotification(_('Peer Test: %s').format(pname),
							E('p', {}, _('RPC call failed: %s').format(err.message || err)), 'error');
					}).finally(() => {
						btn.disabled = false;
					});
				}
			}, _('Test Connection'));

			const resetHostBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-reset',
				'title': _('Remove saved SSH host key for this peer (use after re-flashing the Receiver)'),
				'click': (ev) => {
					const btn = ev.currentTarget;
					const pname = uci.get('ha-filesync', section_id, 'name') || section_id;
					const addr = uci.get('ha-filesync', section_id, 'address') || pname;
					if (!window.confirm(_('Remove saved SSH host key for %s (%s)? The new host key will be trusted on the next connection.').format(pname, addr)))
						return;
					btn.disabled = true;

					return hasUnsavedChanges().then((hasUnsaved) =>
						callResetHost(section_id).then((res) => {
							const lines = [];
							if (hasUnsaved)
								lines.push(E('p', { 'style': 'font-weight:bold;' },
									_('Note: You have unsaved changes. Save & Apply first if you modified this peer.')));

							if (res && res.ok) {
								lines.push(E('p', {}, _('Removed %d saved host key entry(s) for %s.').format(
									res.removed || 0, res.address || addr)));
								ui.addNotification(_('Reset Host Key: %s').format(pname), lines, 'info');
							} else {
								lines.push(E('p', {}, _('Failed to reset host key: %s').format(
									(res && res.error) || _('unknown error'))));
								ui.addNotification(_('Reset Host Key: %s').format(pname), lines, 'error');
							}
						})
					).catch((err) => {
						ui.addNotification(_('Reset Host Key: %s').format(pname),
							E('p', {}, _('RPC call failed: %s').format(err.message || err)), 'error');
					}).finally(() => {
						btn.disabled = false;
					});
				}
			}, _('Reset Host Key'));

			return E('div', { 'style': 'display:flex;gap:4px;white-space:nowrap;' }, [
				testBtn, resetHostBtn
			]);
		};

		const togglePeersSection = (node, roleVal) => {
			const peersNode = node.querySelector('#cbi-ha-filesync-peer');
			if (peersNode)
				peersNode.style.display = (roleVal === 'receiver') ? 'none' : '';
		};

		roleOpt.onchange = (ev, section_id, value) => {
			const mapNode = ev.target.closest('.cbi-map');
			if (mapNode)
				togglePeersSection(mapNode, value);
		};

		return m.render().then((node) => {
			const curRole = uci.get('ha-filesync', 'globals', 'role') || 'sender';
			togglePeersSection(node, curRole);
			return node;
		});
	}
});
