'use strict';
'require view';
'require rpc';
'require network';
'require uci';
'require form';
'require tools.widgets as widgets';
'require tools.firewall-extended as fwx';
'require tools.firewall-extended-ui as fwxui';

function renderRuleScopeBadge(sid) {
	const src = fwx.toZoneList(uci.get('firewall', sid, 'src'));
	const dest = fwx.toZoneList(uci.get('firewall', sid, 'dest'));

	if (src.length === 0)
		return fwxui.renderCapsule(_('Scope'), _('Device Output'), { variant: 'info' });
	if (dest.length === 0)
		return fwxui.renderCapsule(_('Scope'), _('Device Input'), { variant: 'info' });
	if (src.indexOf('*') !== -1)
		return fwxui.renderCapsule(_('Scope'), _('Global Rule'));
	return null;
}

function renderRuleSrc(sid, hosts, groupMap) {
	const src = uci.get('firewall', sid, 'src');
	const dev = uci.get('firewall', sid, 'direction') === 'in' ? uci.get('firewall', sid, 'device') : null;
	const items = [fwxui.renderZoneRefList(src, _('Zone'), groupMap, 'device')];

	if (dev)
		items.push(fwxui.renderCapsule('IF', dev));

	const addrItems = [];
	fwx.map_invert(uci.get('firewall', sid, 'src_ip'), 'toLowerCase').forEach(ip => {
		addrItems.push(fwxui.renderCapsule('IP', ip.val, { inv: ip.inv }));
	});
	fwx.map_invert(uci.get('firewall', sid, 'src_mac'), 'toUpperCase').forEach(mac => {
		addrItems.push(fwxui.renderCapsule('MAC', mac.val, {
			inv: mac.inv,
			hint: hosts.getHostnameByMACAddr(mac.val)
		}));
	});
	fwx.map_invert(uci.get('firewall', sid, 'src_port')).forEach(p => {
		addrItems.push(fwxui.renderCapsule(_('Port'), p.val, { inv: p.inv }));
	});

	if (addrItems.length)
		items.push(fwxui.renderGroup('fwx-addr-group', addrItems));

	return fwxui.renderGroup('fwx-src-col', items, true);
}

function renderRuleDest(sid, groupMap) {
	const dest = uci.get('firewall', sid, 'dest');
	const dev = uci.get('firewall', sid, 'direction') === 'out' ? uci.get('firewall', sid, 'device') : null;
	const items = [fwxui.renderZoneRefList(dest, _('Zone'), groupMap, 'device')];

	if (dev)
		items.push(fwxui.renderCapsule('IF', dev));

	const addrItems = [];
	fwx.map_invert(uci.get('firewall', sid, 'dest_ip'), 'toLowerCase').forEach(ip => {
		addrItems.push(fwxui.renderCapsule('IP', ip.val, { inv: ip.inv }));
	});
	fwx.map_invert(uci.get('firewall', sid, 'dest_port')).forEach(p => {
		addrItems.push(fwxui.renderCapsule(_('Port'), p.val, { inv: p.inv }));
	});

	if (addrItems.length)
		items.push(fwxui.renderGroup('fwx-addr-group', addrItems));

	const ipsetCap = fwxui.renderIpsetCapsule(sid);
	const limitCap = fwxui.renderLimitCapsule(sid);
	if (ipsetCap || limitCap)
		items.push(fwxui.renderGroup('fwx-extra-group', [ipsetCap, limitCap].filter(Boolean)));

	return fwxui.renderGroup('fwx-dest-col', items, true);
}

function renderRuleAction(sid, ctHelpers) {
	const t = (uci.get('firewall', sid, 'target') || '').toUpperCase();
	const h = (uci.get('firewall', sid, 'set_helper') || '').toUpperCase();
	const helperDesc = ctHelpers.find(ctH => ctH.name.toUpperCase() === h)?.description;

	let variant = 'info';
	let val = t || _('Unspecified');
	let details = '';

	if (t === 'ACCEPT') {
		variant = 'accept';
		val = _('Accept');
	}
	else if (t === 'DROP') {
		variant = 'drop';
		val = _('Drop');
	}
	else if (t === 'REJECT') {
		variant = 'reject';
		val = _('Reject');
	}
	else if (t === 'NOTRACK') {
		val = _("Don't track");
	}
	else if (t === 'HELPER') {
		val = _('Assign Helper');
		details = helperDesc || h;
	}
	else if (t === 'MARK') {
		const setMark = uci.get('firewall', sid, 'set_mark');
		val = setMark ? _('Assign Mark') : _('XOR Mark');
		details = setMark || uci.get('firewall', sid, 'set_xmark') || '';
	}
	else if (t === 'DSCP') {
		val = _('Assign DSCP');
		details = uci.get('firewall', sid, 'set_dscp') || '';
	}
	else if (t) {
		variant = null;
		val = t.charAt(0).toUpperCase() + t.slice(1).toLowerCase();
	}
	else {
		variant = null;
	}

	const items = [
		fwxui.renderCapsule(_('Action'), details ? `${val} (${details})` : val, { variant: variant })
	];

	const scopeCap = renderRuleScopeBadge(sid);
	if (scopeCap)
		items.push(scopeCap);

	const logCap = fwxui.renderLogCapsule(sid);
	if (logCap)
		items.push(logCap);

	const timeCap = fwxui.renderTimeCapsule(sid);
	if (timeCap)
		items.push(timeCap);

	return fwxui.renderGroup('fwx-action-col', items, true);
}

return view.extend({
	callConntrackHelpers: rpc.declare({
		object: 'luci',
		method: 'getConntrackHelpers',
		expect: { result: [] }
	}),

	load() {
		return Promise.all([
			network.getHostHints(),
			this.callConntrackHelpers(),
			uci.load('firewall')
		]);
	},

	render([hosts, ctHelpers]) {
		fwxui.ensureStylesheet();

		const m = new form.Map('firewall', _('Firewall - Traffic Rules'),
			_('Traffic rules define policies for packets travelling between zones or Zone Groups, or entering/leaving the router itself.'));

		const filterBar = fwxui.createFilterBar({
			search: true,
			searchPlaceholder: _('Search name, IP, MAC, port, protocol, zone...'),
			zones: true,
			ingressLabel: _('Ingress'),
			egressLabel: _('Egress'),
			allowDevice: true,
			allowAny: true,
			actionOptions: [
				{ value: 'ACCEPT', label: _('Accept') },
				{ value: 'DROP', label: _('Drop') },
				{ value: 'REJECT', label: _('Reject') },
				{ value: 'NOTRACK', label: _("Don't track") },
				{ value: 'HELPER', label: _('Helper') },
				{ value: 'MARK', label: _('Mark') },
				{ value: 'DSCP', label: _('DSCP') }
			],
			scopePills: [
				{ id: 'all', label: _('All') },
				{ id: 'device', label: _('Device (Input/Output)') },
				{ id: 'global', label: _('Global (*)') },
				{ id: 'zone', label: _('Zone Rules') }
			],
			statusFilter: true
		});

		const s = m.section(form.GridSection, 'rule', _('Traffic Rules'));
		s.addremove = true;
		s.anonymous = true;
		s.sortable = true;
		s.cloneable = true;

		s.tab('general', _('General Settings'));
		s.tab('advanced', _('Advanced Settings'));
		s.tab('timed', _('Time Restrictions'));

		s.filter = function(section_id) {
			return (uci.get('firewall', section_id, 'target') || '').toUpperCase() !== 'SNAT';
		};

		s.sectiontitle = function(section_id) {
			return uci.get('firewall', section_id, 'name') || _('Unnamed rule');
		};

		s.handleAdd = function(ev) {
			const st = filterBar.getState();
			const config_name = this.uciconfig || this.map.config;
			const section_id = uci.add(config_name, this.sectiontype);

			let srcVal = st.ingress ? (st.ingress === '__device__' ? [] : [st.ingress]) : null;
			let destVal = st.egress ? (st.egress === '__device__' ? [] : [st.egress]) : null;

			if (srcVal === null && destVal === null) {
				if (st.scope === 'device') {
					srcVal = ['*'];
					destVal = [];
				}
				else if (st.scope === 'global') {
					srcVal = ['*'];
					destVal = ['*'];
				}
				else {
					srcVal = ['wan'];
					destVal = ['lan'];
				}
			}
			else {
				if (srcVal === null)
					srcVal = ['wan'];
				if (destVal === null)
					destVal = ['lan'];
			}

			if (srcVal.length === 0 && destVal.length === 0)
				destVal = ['*'];

			fwx.writeZoneList(config_name, section_id, 'src', srcVal, false);
			fwx.writeZoneList(config_name, section_id, 'dest', destVal, false);

			this.map.addedSection = section_id;
			this.renderMoreOptionsModal(section_id);
		};

		let o;

		o = s.taboption('general', form.Value, 'name', _('Name'));
		o.placeholder = _('Unnamed rule');
		o.modalonly = true;

		o = s.option(form.DummyValue, '_proto', _('Protocol'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return fwxui.renderProtoCapsules(sid, ctHelpers, { defaultProto: 'tcp udp' });
		};

		o = s.option(form.DummyValue, '_src', _('Source'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderRuleSrc(sid, hosts, fwx.getZoneGroupMap());
		};

		o = s.option(form.DummyValue, '_dest', _('Destination'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderRuleDest(sid, fwx.getZoneGroupMap());
		};

		o = s.option(form.DummyValue, '_target', _('Action'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderRuleAction(sid, ctHelpers);
		};

		o = s.option(form.Flag, 'enabled', _('Enable'));
		o.modalonly = false;
		o.default = o.enabled;
		o.rmempty = false;
		o.editable = true;

		/* Modal fields */
		o = s.taboption('advanced', form.ListValue, 'direction', _('Match device'));
		o.modalonly = true;
		o.value('', _('unspecified'));
		o.value('in', _('Inbound device'));
		o.value('out', _('Outbound device'));
		o.cfgvalue = function(section_id) {
			const val = uci.get('firewall', section_id, 'direction');
			switch (val) {
			case 'in':
			case 'ingress':
				return 'in';
			case 'out':
			case 'egress':
				return 'out';
			}
			return null;
		};

		o = s.taboption('advanced', widgets.DeviceSelect, 'device', _('Device name'),
			_('Specifies whether to tie this traffic rule to a specific inbound or outbound network device.'));
		o.modalonly = true;
		o.noaliases = true;
		o.rmempty = false;
		o.depends('direction', 'in');
		o.depends('direction', 'out');

		o = s.taboption('advanced', form.ListValue, 'family', _('Restrict to address family'));
		o.modalonly = true;
		o.rmempty = true;
		o.value('', _('IPv4 and IPv6'));
		o.value('ipv4', _('IPv4 only'));
		o.value('ipv6', _('IPv6 only'));
		o.validate = function(section_id, value) {
			fwx.updateHostHints(this.map, section_id, 'src_ip', value, hosts);
			fwx.updateHostHints(this.map, section_id, 'dest_ip', value, hosts);
			return true;
		};

		o = s.taboption('general', fwx.CBIProtocolSelect, 'proto', _('Protocol'));
		o.modalonly = true;
		o.default = 'tcp udp';

		o = s.taboption('advanced', form.MultiValue, 'icmp_type', _('Match ICMP type'));
		o.modalonly = true;
		o.multiple = true;
		o.custom = true;
		o.cast = 'table';
		o.placeholder = _('any/all');
		[
			'address-mask-reply', 'address-mask-request', 'address-unreachable', 'bad-header',
			'certification-path-solicitation-message', 'certification-path-advertisement-message',
			'communication-prohibited', 'destination-unreachable', 'duplicate-address-request',
			'duplicate-address-confirmation', 'echo-reply', 'echo-request',
			'extended-echo-request', 'extended-echo-reply', 'fmipv6-message',
			'fragmentation-needed', 'home-agent-address-discovery-reply-message',
			'home-agent-address-discovery-request-message', 'host-precedence-violation',
			'host-prohibited', 'host-redirect', 'host-unknown', 'host-unreachable',
			'ilnpv6-locator-update-message', 'inverse-neighbour-discovery-advertisement-message',
			'inverse-neighbour-discovery-solicitation-message', 'ip-header-bad',
			'mobile-prefix-advertisement', 'mobile-prefix-solicitation', 'mpl-control-message',
			'multicast-listener-query', 'multicast-listener-report', 'multicast-listener-done',
			'multicast-router-advertisement', 'multicast-router-solicitation',
			'multicast-router-termination', 'neighbour-advertisement', 'neighbour-solicitation',
			'network-prohibited', 'network-redirect', 'network-unknown', 'network-unreachable',
			'no-route', 'node-info-query', 'node-info-response', 'packet-too-big',
			'parameter-problem', 'port-unreachable', 'precedence-cutoff', 'protocol-unreachable',
			'redirect', 'required-option-missing', 'router-advertisement', 'router-renumbering',
			'router-solicitation', 'rpl-control-message', 'source-quench', 'source-route-failed',
			'time-exceeded', 'timestamp-reply', 'timestamp-request', 'TOS-host-redirect',
			'TOS-host-unreachable', 'TOS-network-redirect', 'TOS-network-unreachable',
			'ttl-zero-during-reassembly', 'ttl-zero-during-transit',
			'v2-multicast-listener-report', 'unknown-header-type', 'unknown-option'
		].forEach(t => o.value(t));
		o.depends({ proto: 'icmp', '!contains': true });
		o.depends({ proto: 'icmpv6', '!contains': true });

		o = s.taboption('general', fwxui.CBIZoneGroupSelect, 'src', _('Source zone(s)'));
		o.modalonly = true;
		o.multiple = true;
		o.allowgroups = true;
		o.allowany = true;
		o.allowlocal = 'src';

		o = s.taboption('advanced', form.Value, 'ipset', _('Use ipset'));
		uci.sections('firewall', 'ipset', function(ipset) {
			if (typeof(ipset.name) === 'string')
				o.value(ipset.name, ipset.comment ? '%s (%s)'.format(ipset.name, ipset.comment) : ipset.name);
		});
		o.modalonly = true;
		o.rmempty = true;

		if (fwx.hasMacRangeSupport())
			fwx.addMACOption(s, 'advanced', 'src_mac', _('Source MAC address (range)'),
				_('Enter a MAC address or a range'), hosts);
		else
			fwx.addMACOption(s, 'advanced', 'src_mac', _('Source MAC address'), null, hosts);
		fwx.addIPOption(s, 'general', 'src_ip', _('Source address'), null, '', hosts, true);

		o = s.taboption('general', form.Value, 'src_port', _('Source port'));
		o.modalonly = true;
		o.datatype = 'list(neg(portrange))';
		o.placeholder = _('any');
		o.depends({ proto: 'tcp', '!contains': true });
		o.depends({ proto: 'udp', '!contains': true });

		o = s.taboption('general', fwxui.CBIZoneGroupSelect, 'dest', _('Destination zone(s)'));
		o.modalonly = true;
		o.multiple = true;
		o.allowgroups = true;
		o.allowany = true;
		o.allowlocal = 'dest';

		fwx.addIPOption(s, 'general', 'dest_ip', _('Destination address'), null, '', hosts, true);

		o = s.taboption('general', form.Value, 'dest_port', _('Destination port'));
		o.modalonly = true;
		o.datatype = 'list(neg(portrange))';
		o.placeholder = _('any');
		o.depends({ proto: 'tcp', '!contains': true });
		o.depends({ proto: 'udp', '!contains': true });

		o = s.taboption('general', form.ListValue, 'target', _('Action'));
		o.modalonly = true;
		o.default = 'ACCEPT';
		o.rmempty = false;
		o.value('DROP', _('drop'));
		o.value('ACCEPT', _('accept'));
		o.value('REJECT', _('reject'));
		o.value('NOTRACK', _("don't track"));
		o.value('HELPER', _('assign conntrack helper'));
		o.value('MARK_SET', _('apply firewall mark'));
		o.value('MARK_XOR', _('XOR firewall mark'));
		o.value('DSCP', _('DSCP classification'));
		o.cfgvalue = function(section_id) {
			const t = uci.get('firewall', section_id, 'target');
			const setM = uci.get('firewall', section_id, 'set_mark');
			if (t === 'MARK')
				return setM ? 'MARK_SET' : 'MARK_XOR';
			return t;
		};
		o.write = function(section_id, value) {
			return this.super('write', [section_id, (value === 'MARK_SET' || value === 'MARK_XOR') ? 'MARK' : value]);
		};

		o = s.taboption('general', form.ListValue, 'set_helper', _('Tracking helper'),
			_('Assign the specified connection tracking helper to matched traffic.'));
		o.modalonly = true;
		o.placeholder = _('any');
		o.depends('target', 'HELPER');
		ctHelpers.forEach(cth => o.value(cth.name, '%s (%s)'.format(cth.description, cth.name.toUpperCase())));

		o = s.taboption('advanced', form.Value, 'helper', _('Match helper'),
			_('Match traffic using the specified connection tracking helper.'));
		o.modalonly = true;
		o.placeholder = _('any');
		ctHelpers.forEach(cth => o.value(cth.name, '%s (%s)'.format(cth.description, cth.name.toUpperCase())));
		o.validate = function(section_id, value) {
			if (value === '' || value == null)
				return true;
			const cleanVal = value.replace(/^!\s*/, '');
			if (ctHelpers.some(cth => cleanVal === cth.name))
				return true;
			return _('Unknown or not installed conntrack helper "%s"').format(value);
		};

		fwx.addMarkOption(s, 1);
		fwx.addMarkOption(s, 2);
		fwx.addDSCPOption(s, true);

		fwx.addMarkOption(s, false);
		fwx.addDSCPOption(s, false);
		fwx.addLimitOption(s);
		fwx.addLimitBurstOption(s);

		o = s.taboption('advanced', form.Flag, 'log', _('Enable logging'), _('Log matched packets to syslog.'));
		o.modalonly = true;

		o = s.taboption('advanced', form.Value, 'log_limit', _('Limit log messages'));
		o.depends('log', '1');
		o.placeholder = '10/minute';
		o.modalonly = true;

		fwx.addTimeRestrictions(s);

		return m.render().then(mapDom => {
			const secEl = mapDom.querySelector('#cbi-firewall-rule');
			if (secEl && secEl.parentNode) {
				secEl.parentNode.insertBefore(filterBar.element, secEl);
				filterBar.bindSection(secEl, (sid, rowText, st) => {
					const gMap = fwx.getZoneGroupMap();
					const srcList = fwx.toZoneList(uci.get('firewall', sid, 'src'));
					const destList = fwx.toZoneList(uci.get('firewall', sid, 'dest'));

					if (st.query && rowText.indexOf(st.query) === -1)
						return false;
					if (st.scope === 'device' && srcList.length > 0 && destList.length > 0)
						return false;
					if (st.scope === 'global' && srcList.indexOf('*') === -1)
						return false;
					if (st.scope === 'zone' && (srcList.length === 0 || destList.length === 0 || srcList.indexOf('*') !== -1))
						return false;
					if (st.ingress && !fwx.matchesZoneFilter(srcList, st.ingress, st.includeAny, gMap))
						return false;
					if (st.egress && !fwx.matchesZoneFilter(destList, st.egress, st.includeAny, gMap))
						return false;
					if (st.action && (uci.get('firewall', sid, 'target') || '').toUpperCase() !== st.action)
						return false;
					if (st.status) {
						const en = uci.get('firewall', sid, 'enabled') !== '0';
						if ((st.status === 'enabled') !== en)
							return false;
					}
					return true;
				});
			}

			return mapDom;
		});
	}
});
