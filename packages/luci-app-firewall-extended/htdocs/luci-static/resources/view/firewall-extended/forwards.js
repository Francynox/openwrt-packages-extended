'use strict';
'require view';
'require rpc';
'require network';
'require uci';
'require form';
'require tools.firewall-extended as fwx';
'require tools.firewall-extended-ui as fwxui';

function inferRedirectFamily(sid) {
	const dip = uci.get('firewall', sid, 'dest_ip') || '';
	return dip.indexOf(':') !== -1 ? 'IPv6' : 'IPv4';
}

function renderSrcColumn(sid, hosts, groupMap) {
	const src = uci.get('firewall', sid, 'src');
	const items = [fwxui.renderZoneRefList(src, _('Zone'), groupMap, _('Unspecified'))];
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

function renderDestColumn(sid) {
	const addrItems = [];

	fwx.map_invert(uci.get('firewall', sid, 'src_dip'), 'toLowerCase').forEach(ip => {
		addrItems.push(fwxui.renderCapsule('IP', ip.val, { inv: ip.inv }));
	});
	fwx.map_invert(uci.get('firewall', sid, 'src_dport')).forEach(p => {
		addrItems.push(fwxui.renderCapsule(_('Port'), p.val, { inv: p.inv }));
	});

	const rows = [
		addrItems.length ? fwxui.renderGroup('fwx-addr-group', addrItems) : E('span', { class: 'fwx-muted' }, _('Any external IP/port'))
	];

	const ipsetCap = fwxui.renderIpsetCapsule(sid);
	const limitCap = fwxui.renderLimitCapsule(sid);
	if (ipsetCap || limitCap)
		rows.push(fwxui.renderGroup('fwx-extra-group', [ipsetCap, limitCap].filter(Boolean)));

	return fwxui.renderGroup('fwx-dest-col', rows, true);
}

function renderReflectionCapsule(sid, zoneMap, groupMap, localAddrs) {
	const res = fwx.evaluateRedirectReflection(sid, zoneMap, groupMap, localAddrs);
	if (res.state === 'na')
		return null;

	if (res.state === 'off') {
		const reasons = {
			disabled: _('NAT Reflection explicitly disabled on this redirect'),
			zone_unmasq: _('Source zone does not masquerade and reflection is unset'),
			neg_src_dip_cross: _("Cannot reflect cross-zone redirect with negated src_dip"),
			neg_src_dip_same_external: _("Cannot reflect same-zone redirect with negated src_dip and reflection_src 'external'"),
			neg_src_dip_mixed_external: _("Cannot reflect cross-zone redirect with negated src_dip or same-zone hairpin with reflection_src 'external'"),
			no_zones: _('Reflection zones could not be resolved'),
			no_pairs: _('No matching reflection zone pairs')
		};
		return fwxui.renderCapsule(_('NAT Reflection'), _('Off'), {
			hint: reasons[res.reason] || _('NAT Reflection inactive')
		});
	}

	const srcLabel = res.reflSrc === 'external' ? _('External') : _('Internal');
	const zonesList = (res.activeZones && res.activeZones.length ? res.activeZones : res.rzones).join(', ');
	const warnSuffix = res.multiExternalWarn
		? ' — ' + _('Warning: "external" with multiple ingress zones maps SNAT to the first zone only; consider "internal"')
		: '';

	if (res.state === 'partial') {
		if (res.blockedByNegSrcDip && res.hairpinOnly) {
			const hairpinList = (res.hairpinZones && res.hairpinZones.length ? res.hairpinZones : res.rzones).join(', ');
			return fwxui.renderCapsule(_('NAT Reflection'), _('Partial (Hairpin)'), {
				variant: 'warn',
				hint: _('Skipping cross-zone reflection with negated src_dip (keeping same-zone hairpin for %s)').format(hairpinList)
			});
		}

		return fwxui.renderCapsule(_('NAT Reflection'), _('Partial'), {
			variant: 'warn',
			hint: _('Active on some source zones only (zones: %s, source: %s)').format(zonesList, srcLabel) + warnSuffix
		});
	}

	if (res.hairpinOnly) {
		return fwxui.renderCapsule(_('NAT Reflection'), _('Hairpin SNAT'), {
			variant: res.multiExternalWarn ? 'warn' : 'primary',
			hint: _('Same-zone ct status dnat hairpin SNAT in %s (source: %s)').format(zonesList, srcLabel) + warnSuffix
		});
	}

	return fwxui.renderCapsule(_('NAT Reflection'), '%s (%s)'.format(srcLabel, zonesList), {
		variant: res.multiExternalWarn ? 'warn' : 'primary',
		hint: _('Reflection zones: %s · Reflection Source: %s').format(zonesList, srcLabel) + warnSuffix
	});
}

function renderActionColumn(sid, zoneMap, groupMap, localAddrs) {
	const isRedir = fwx.isPortRedirection(sid, localAddrs);
	const destZone = uci.get('firewall', sid, 'dest');
	const destIp = (uci.get('firewall', sid, 'dest_ip') || '').toLowerCase();
	const destPort = uci.get('firewall', sid, 'dest_port');

	const rows = [];
	if (isRedir) {
		rows.push(fwxui.renderCapsule(_('Type'), _('Port Redirection'), {
			variant: 'info',
			hint: _('DNAT to local service hosted on the router (input chain)')
		}));
	}
	else {
		rows.push(fwxui.renderCapsule(_('Type'), _('Port Forward'), {
			variant: 'accept',
			hint: _('DNAT forwarded to internal host (forward chain)')
		}));
	}

	const targetRow = [
		destZone ? fwxui.renderZoneRefBadge(destZone, _('To'), groupMap) : fwxui.renderZoneRefBadge('', _('To'), groupMap)
	];
	if (destIp)
		targetRow.push(fwxui.renderCapsule(_('IP'), destIp));
	if (destPort)
		targetRow.push(fwxui.renderCapsule(_('Port'), destPort));
	rows.push(fwxui.renderGroup('fwx-target-row', targetRow));

	const badges = [];
	const reflCap = renderReflectionCapsule(sid, zoneMap, groupMap, localAddrs);
	if (reflCap)
		badges.push(reflCap);

	if (uci.get('firewall', sid, 'filter_rule') === '0') {
		badges.push(fwxui.renderCapsule(_('Filter'), _('Manual'), {
			variant: 'warn',
			hint: _('option filter_rule=0: automatic post-DNAT filter rule disabled; requires explicit Traffic Rule')
		}));
	}

	const logCap = fwxui.renderLogCapsule(sid);
	if (logCap)
		badges.push(logCap);

	const timeCap = fwxui.renderTimeCapsule(sid);
	if (timeCap)
		badges.push(timeCap);

	if (badges.length)
		rows.push(fwxui.renderGroup('fwx-action-meta', badges));

	return fwxui.renderGroup('fwx-action-col', rows, true);
}

function validate_opt_family(m, section_id, opt) {
	const dopt = m.section.getOption('dest_ip');
	const fmopt = m.section.getOption('family');

	if ((!dopt.isValid(section_id) && opt !== 'dest_ip') || (!fmopt.isValid(section_id) && opt !== 'family'))
		return true;

	const dip = dopt.formvalue(section_id) || '';
	const fm = fmopt.formvalue(section_id) || '';

	if (!fm || (fm === 'any' && !dip) || (fm === 'ipv6' && (dip.indexOf(':') !== -1 || !dip)) || (fm === 'ipv4' && dip.indexOf(':') === -1))
		return true;

	return _('Address family and Internal IP address must match');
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
			fwx.fetchNetworkDevices(),
			uci.load('firewall')
		]);
	},

	render([hosts, ctHelpers, devs]) {
		fwxui.ensureStylesheet();

		const localAddrs = fwx.collectLocalAddrs(devs);

		const m = new form.Map('firewall', _('Firewall - Port Forwards'),
			_('Port Forwards translate external traffic to internal hosts, while Port Redirections rewrite traffic to local services on the router.'));

		const filterBar = fwxui.createFilterBar({
			search: true,
			searchPlaceholder: _('Search name, IP, port, protocol, zone...'),
			zones: true,
			ingressLabel: _('Ingress'),
			egressLabel: _('Internal Zone'),
			egressConcreteOnly: true,
			allowAny: false,
			allowDevice: false,
			typeOptions: [
				{ value: 'forward', label: _('Port Forward') },
				{ value: 'redirection', label: _('Port Redirection') },
				{ value: 'decoupled', label: _('Decoupled Filter (Manual)') }
			],
			statusFilter: true
		});

		const s = m.section(form.GridSection, 'redirect', _('Port Forwards'));
		s.addremove = true;
		s.anonymous = true;
		s.sortable = true;
		s.cloneable = true;

		s.tab('general', _('General Settings'));
		s.tab('advanced', _('Advanced Settings'));
		s.tab('timed', _('Time Restrictions'));

		s.filter = function(section_id) {
			return (uci.get('firewall', section_id, 'target') || 'dnat').toLowerCase() !== 'snat';
		};

		s.sectiontitle = function(section_id) {
			return uci.get('firewall', section_id, 'name') || _('Unnamed forward');
		};

		s.handleAdd = function(ev) {
			const st = filterBar.getState();
			const config_name = this.uciconfig || this.map.config;
			const section_id = uci.add(config_name, this.sectiontype);

			fwx.writeZoneList(config_name, section_id, 'src', [st.ingress || 'wan'], false);
			if (st.type === 'redirection')
				uci.unset(config_name, section_id, 'dest');
			else
				uci.set(config_name, section_id, 'dest', st.egress || 'lan');
			uci.set(config_name, section_id, 'target', 'DNAT');

			this.map.addedSection = section_id;
			this.renderMoreOptionsModal(section_id);
		};

		let o;

		o = s.taboption('general', form.Value, 'name', _('Name'));
		o.placeholder = _('Unnamed forward');
		o.modalonly = true;

		o = s.option(form.DummyValue, '_proto', _('Protocol'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return fwxui.renderProtoCapsules(sid, ctHelpers, {
				defaultProto: 'tcp udp',
				inferFamily: inferRedirectFamily
			});
		};

		o = s.option(form.DummyValue, '_src', _('Source'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderSrcColumn(sid, hosts, fwx.getZoneGroupMap());
		};

		o = s.option(form.DummyValue, '_dest', _('Destination'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderDestColumn(sid);
		};

		o = s.option(form.DummyValue, '_action', _('Action'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderActionColumn(sid, fwx.getZoneMap(), fwx.getZoneGroupMap(), localAddrs);
		};

		o = s.option(form.Flag, 'enabled', _('Enable'));
		o.modalonly = false;
		o.default = o.enabled;
		o.editable = true;

		/* Modal options */
		o = s.taboption('general', form.ListValue, 'family', _('Restrict to address family'));
		o.modalonly = true;
		o.rmempty = true;
		o.value('any', _('IPv4 and IPv6'));
		o.value('ipv4', _('IPv4 only'));
		o.value('ipv6', _('IPv6 only'));
		o.value('', _('automatic'));
		o.cfgvalue = function(section_id) {
			const val = this.map.data.get(this.map.config, section_id, 'family');
			if (!val) return '';
			if (val === 'any' || val === 'all' || val === '*') return 'any';
			if (val === 'inet' || String(val).indexOf('4') !== -1) return 'ipv4';
			if (String(val).indexOf('6') !== -1) return 'ipv6';
			return '';
		};
		o.validate = function(section_id, value) {
			fwx.updateHostHints(this.map, section_id, 'dest_ip', value, hosts);
			return validate_opt_family(this, section_id, 'family');
		};

		o = s.taboption('general', fwx.CBIProtocolSelect, 'proto', _('Protocol'));
		o.modalonly = true;
		o.default = 'tcp udp';

		o = s.taboption('general', fwxui.CBIZoneGroupSelect, 'src', _('Source zone(s)'));
		o.modalonly = true;
		o.multiple = true;
		o.allowgroups = true;
		o.allowany = false;
		o.rmempty = false;
		o.default = 'wan';
		o.validate = function(section_id, value) {
			if (!fwx.toZoneList(value).length)
				return _('At least one source zone or Zone Group is required for DNAT redirects');
			return true;
		};

		o = s.taboption('advanced', form.Value, 'ipset', _('Use ipset'));
		uci.sections('firewall', 'ipset', function(ipset) {
			if (typeof(ipset.name) === 'string')
				o.value(ipset.name, ipset.comment ? '%s (%s)'.format(ipset.name, ipset.comment) : ipset.name);
		});
		o.modalonly = true;
		o.rmempty = true;

		o = fwx.addMACOption(s, 'advanced', 'src_mac', _('Source MAC address'),
			_('Only match incoming traffic from these MACs.'), hosts);
		o.rmempty = true;

		o = fwx.addIPOption(s, 'advanced', 'src_ip', _('Source IP address'),
			_('Only match incoming traffic from this IP or range.'), '', hosts, false);
		o.rmempty = true;
		o.datatype = 'neg(ipmask("true"))';

		o = s.taboption('advanced', form.Value, 'src_port', _('Source port'),
			_('Only match incoming traffic originating from the given source port or port range on the client host'));
		o.modalonly = true;
		o.rmempty = true;
		o.datatype = 'neg(portrange)';
		o.placeholder = _('any');
		o.depends({ proto: 'tcp', '!contains': true });
		o.depends({ proto: 'udp', '!contains': true });

		o = fwx.addLocalIPOption(s, 'advanced', 'src_dip', _('External IP address'),
			_('Only match incoming traffic directed at the given IP address.'), devs);
		o.datatype = 'neg(ipmask("true"))';
		o.rmempty = true;

		o = s.taboption('general', form.Value, 'src_dport', _('External port'),
			_('Match incoming traffic directed at the given destination port or port range on this host. Leave empty for 1:1 or IPSet-matched forwarding.'));
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = _('any');
		o.datatype = 'neg(portrange)';
		o.depends({ proto: 'tcp', '!contains': true });
		o.depends({ proto: 'udp', '!contains': true });

		o = s.taboption('general', fwxui.CBIZoneGroupSelect, 'dest', _('Internal zone'));
		o.modalonly = true;
		o.multiple = false;
		o.allowgroups = false;
		o.allowany = false;
		o.rmempty = true;
		o.emptyLabel = _('Port Redirection (local / auto-resolve)');

		o = fwx.addIPOption(s, 'general', 'dest_ip', _('Internal IP address'),
			_('Redirect matched incoming traffic to the specified internal host. Leave empty or use a router IP for a Port Redirection.'), '', hosts, false);
		o.rmempty = true;
		o.datatype = 'ipmask';
		o.validate = function(section_id, value) {
			return validate_opt_family(this, section_id, 'dest_ip');
		};

		o = s.taboption('general', form.Value, 'dest_port', _('Internal port'),
			_('Redirect matched incoming traffic to the given port on the internal host'));
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = _('any');
		o.datatype = 'portrange';
		o.depends({ proto: 'tcp', '!contains': true });
		o.depends({ proto: 'udp', '!contains': true });

		o = s.taboption('advanced', form.Flag, 'filter_rule', _('Auto-generate filter rule'),
			_('Automatically emit a matching post-DNAT filter rule in forward_<src> or input_<src>. Uncheck to manage acceptance explicitly via Traffic Rules.'));
		o.modalonly = true;
		o.default = o.enabled;
		o.rmempty = true;

		o = s.taboption('advanced', form.ListValue, 'reflection', _('NAT Reflection'),
			_('Tri-state NAT Reflection policy. "Auto" inherits the source zone policy (zone reflection or masquerade).'));
		o.modalonly = true;
		o.rmempty = true;
		o.value('', _('Auto (inherit from source zone)'));
		o.value('1', _('Enabled'));
		o.value('0', _('Disabled'));
		o.default = '';

		o = s.taboption('advanced', form.ListValue, 'reflection_src', _('Reflection Source'),
			_('Specifies whether to use the internal router subnet IP or external public IP for reflected SNAT traffic. With multiple ingress zones, "external" maps SNAT to the first zone only ("internal" recommended).'));
		o.modalonly = true;
		o.depends('reflection', '');
		o.depends('reflection', '1');
		o.value('internal', _('Use internal IP address'));
		o.value('external', _('Use external IP address'));
		o.write = function(section_id, value) {
			uci.set('firewall', section_id, 'reflection_src', (value !== 'internal') ? value : null);
		};

		o = s.taboption('advanced', fwxui.CBIZoneGroupSelect, 'reflection_zone', _('Reflection Zones'),
			_('Zones or Zone Groups from which reflection rules shall be created. If unset, only the internal destination zone is used.'));
		o.modalonly = true;
		o.multiple = true;
		o.allowgroups = true;
		o.allowany = false;
		o.rmempty = true;
		o.depends('reflection', '');
		o.depends('reflection', '1');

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

		fwx.addMarkOption(s, false);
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
			const secEl = mapDom.querySelector('#cbi-firewall-redirect');
			if (secEl && secEl.parentNode) {
				secEl.parentNode.insertBefore(filterBar.element, secEl);
				filterBar.bindSection(secEl, (sid, rowText, st) => {
					const gMap = fwx.getZoneGroupMap();
					if (st.query && rowText.indexOf(st.query) === -1)
						return false;
					if (st.ingress && !fwx.matchesZoneFilter(uci.get('firewall', sid, 'src'), st.ingress, false, gMap))
						return false;
					if (st.egress && !fwx.matchesZoneFilter(uci.get('firewall', sid, 'dest'), st.egress, false, gMap))
						return false;
					if (st.type === 'forward' && fwx.isPortRedirection(sid, localAddrs))
						return false;
					if (st.type === 'redirection' && !fwx.isPortRedirection(sid, localAddrs))
						return false;
					if (st.type === 'decoupled' && uci.get('firewall', sid, 'filter_rule') !== '0')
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
