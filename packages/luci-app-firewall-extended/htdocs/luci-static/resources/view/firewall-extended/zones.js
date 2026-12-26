'use strict';
'require view';
'require rpc';
'require uci';
'require form';
'require network';
'require firewall as fwmodel';
'require tools.widgets as widgets';
'require tools.firewall-extended as fwx';
'require tools.firewall-extended-ui as fwxui';

return view.extend({
	callConntrackHelpers: rpc.declare({
		object: 'luci',
		method: 'getConntrackHelpers',
		expect: { result: [] }
	}),

	load() {
		return Promise.all([
			this.callConntrackHelpers(),
			fwmodel.getDefaults(),
			uci.load('firewall'),
			network.getNetworks(),
			network.getDevices()
		]);
	},

	render([ctHelpers, fwDefaults]) {
		fwxui.ensureStylesheet();

		const m = new form.Map('firewall', _('Firewall - General Settings'),
			_('The firewall creates zones over your network interfaces to control network traffic flow, and Zone Groups to manage policies across multiple zones.'));

		/* 1. General Defaults */
		let s = m.section(form.TypedSection, 'defaults', _('General Settings'));
		s.anonymous = true;
		s.addremove = false;

		let o = s.option(form.Flag, 'synflood_protect', _('Enable SYN-flood protection'));
		o.cfgvalue = function(section_id) {
			const val = uci.get('firewall', section_id, 'synflood_protect');
			return (val != null) ? val : uci.get('firewall', section_id, 'syn_flood');
		};
		o.write = function(section_id, value) {
			uci.unset('firewall', section_id, 'syn_flood');
			uci.set('firewall', section_id, 'synflood_protect', value);
		};
		o.remove = function(section_id) {
			uci.unset('firewall', section_id, 'syn_flood');
			uci.unset('firewall', section_id, 'synflood_protect');
		};

		o = s.option(form.Flag, 'drop_invalid', _('Drop invalid packets'));

		o = s.option(form.MultiValue, 'log_invalid', _('Log invalid packets'),
			_('Log packets dropped due to invalid conntrack state on the selected chains to syslog.'));
		o.depends('drop_invalid', '1');
		o.value('input', _('Input', 'firewall input'));
		o.value('forward', _('Forward', 'firewall forward'));
		o.value('output', _('Output', 'firewall output'));
		o.placeholder = _('Disabled');
		o.cfgvalue = function(section_id) {
			const val = uci.get('firewall', section_id, 'log_invalid');
			if (val === '1')
				return ['input', 'forward', 'output'];
			return (val && val !== '0') ? L.toArray(val) : [];
		};
		o.write = function(section_id, value) {
			const list = L.toArray(value);
			uci.set('firewall', section_id, 'log_invalid', list.length === 3 ? '1' : list);
		};

		o = s.option(fwxui.CBIZoneGroupSelect, 'log_invalid_zone', _('Log invalid zones'),
			_('Restrict invalid packet logging to the selected zones or Zone Groups. Leave empty for all zones.'));
		o.depends({ drop_invalid: '1', log_invalid: 'input', '!contains': true });
		o.depends({ drop_invalid: '1', log_invalid: 'forward', '!contains': true });
		o.depends({ drop_invalid: '1', log_invalid: 'output', '!contains': true });
		o.multiple = true;
		o.allowgroups = true;
		o.allowany = false;
		o.optional = true;
		o.placeholder = _('All zones');

		o = s.option(form.Value, 'log_invalid_limit', _('Limit invalid log messages'),
			_('Rate limit for invalid packet log messages per direction (e.g. <em>10/minute</em>). Set to <em>0</em> to disable rate limiting.'));
		o.depends({ drop_invalid: '1', log_invalid: 'input', '!contains': true });
		o.depends({ drop_invalid: '1', log_invalid: 'forward', '!contains': true });
		o.depends({ drop_invalid: '1', log_invalid: 'output', '!contains': true });
		o.placeholder = '10/minute';
		o.validate = function(section_id, value) {
			if (value == null || value === '')
				return true;
			const m = String(value).match(/^([0-9]+)(?:\/([a-z]+))?$/);
			if (!m || (m[2] && !['second', 'minute', 'hour', 'day'].some(u => u.startsWith(m[2]))))
				return _('Invalid limit value');
			return true;
		};

		const defPolicies = [
			s.option(form.ListValue, 'input', _('Input', 'firewall input')),
			s.option(form.ListValue, 'output', _('Output', 'firewall output')),
			s.option(form.ListValue, 'forward', _('Forward', 'firewall forward'))
		];
		for (let popt of defPolicies) {
			popt.value('REJECT', _('reject'));
			popt.value('DROP', _('drop'));
			popt.value('ACCEPT', _('accept'));
		}

		/* 2. Routing / NAT Offloading */
		if (L.hasSystemFeature('offloading')) {
			s = m.section(form.TypedSection, 'defaults', _('Routing/NAT Offloading'),
				_('Not fully compatible with QoS/SQM.'));
			s.anonymous = true;
			s.addremove = false;

			o = s.option(form.RichListValue, 'offloading_type', _('Flow offloading type'));
			o.value('0', _('None'));
			o.value('1', _('Software flow offloading'), _('Software based offloading for routing/NAT.'));
			o.value('2', _('Hardware flow offloading'), _('Hardware based offloading for routing with/without NAT.') + ' ' + _('Requires hardware NAT support.'));
			o.optional = false;
			o.load = function(section_id) {
				const flow = uci.get('firewall', section_id, 'flow_offloading');
				const hw = uci.get('firewall', section_id, 'flow_offloading_hw');
				return (flow === '1') ? (hw === '1' ? '2' : '1') : '0';
			};
			o.write = function(section_id, value) {
				uci.set('firewall', section_id, 'flow_offloading', value === '0' ? null : '1');
				uci.set('firewall', section_id, 'flow_offloading_hw', value === '2' ? '1' : null);
			};
		}

		/* 3. Zones */
		const sz = m.section(form.GridSection, 'zone', _('Zones'));
		sz.addremove = true;
		sz.anonymous = true;
		sz.sortable = true;
		sz.nodescriptions = true;

		sz.handleRemove = function(section_id, ev) {
			const name = uci.get('firewall', section_id, 'name');
			return fwxui.confirmSafeDelete(name, _('Zone'), () => {
				if (name)
					fwx.applySafeDelete(section_id, name);
				else
					uci.remove('firewall', section_id);
				return this.map.save(null, true);
			});
		};

		sz.tab('general', _('General Settings'));
		sz.tab('advanced', _('Advanced Settings'));
		sz.tab('conntrack', _('Conntrack Settings'));

		o = sz.taboption('general', form.DummyValue, '_generalinfo');
		o.rawhtml = true;
		o.modalonly = true;
		o.cfgvalue = function(section_id) {
			const name = uci.get('firewall', section_id, 'name') || _('this new zone');
			return _('This section defines common properties of %q. The <em>input</em> and <em>output</em> options set the default policies for traffic entering and leaving this zone while <em>Intra zone forward</em> describes the policy for forwarded traffic between different networks within the zone. Inter-zone forwardings are managed in the <em>Zone Forwardings</em> section below.')
				.replace(/%q/g, '"' + name + '"');
		};

		o = sz.taboption('general', form.Value, 'name', _('Name'));
		o.placeholder = _('Unnamed zone');
		o.modalonly = true;
		o.rmempty = false;
		o.datatype = 'ucifw4zonename';
		o.validate = function(section_id, value) {
			if (!value)
				return _('Zone name is required');
			const taken = fwx.isZoneNameTaken(value, section_id);
			if (taken === 'zone')
				return _('A zone named "%s" already exists').format(value);
			if (taken === 'zone_group')
				return _('A Zone Group named "%s" already exists (zones and Zone Groups share one namespace)').format(value);
			return true;
		};
		o.write = function(section_id, formvalue) {
			const oldName = uci.get('firewall', section_id, 'name');
			uci.set('firewall', section_id, 'name', formvalue);
			if (oldName && oldName !== formvalue)
				fwx.renameZoneOrGroup(oldName, formvalue);
		};

		o = sz.option(fwxui.CBIEffectiveZoneForwards, '_info', _('Zone ⇒ Forwards'));
		o.editable = true;
		o.modalonly = false;

		const zPols = [
			sz.taboption('general', form.ListValue, 'input', _('Input', 'firewall input')),
			sz.taboption('general', form.ListValue, 'output', _('Output', 'firewall output')),
			sz.taboption('general', form.ListValue, 'forward', _('Intra zone forward'))
		];
		for (let popt of zPols) {
			popt.value('REJECT', _('reject'));
			popt.value('DROP', _('drop'));
			popt.value('ACCEPT', _('accept'));
			popt.editable = true;
			popt.rmempty = false;
		}
		zPols[0].default = fwDefaults.getInput();
		zPols[1].default = fwDefaults.getOutput();
		zPols[2].default = fwDefaults.getForward();

		o = sz.taboption('general', form.Flag, 'masq', _('Masquerading'),
			_('Enable IPv4 Masquerading (SNAT) for outbound traffic on this zone. Typically enabled on the <em>wan</em> zone.'));
		o.editable = true;
		o.tooltip = function(section_id) {
			const family = uci.get('firewall', section_id, 'family');
			const masq_src = uci.get('firewall', section_id, 'masq_src');
			const masq_dest = uci.get('firewall', section_id, 'masq_dest');
			if ((!family || family.indexOf('6') === -1) && (masq_src || masq_dest))
				return _('Limited masquerading enabled');
			return null;
		};

		o = sz.taboption('general', form.ListValue, 'reflection', _('NAT Reflection'),
			_('Default NAT Reflection policy for redirects entering this zone. "Auto" follows Masquerading (masq/masq6).'));
		o.value('', _('Auto'));
		o.value('1', _('Enabled'));
		o.value('0', _('Disabled'));
		o.default = '';
		o.rmempty = true;
		o.editable = true;

		o = sz.taboption('general', form.Flag, 'mtu_fix', _('MSS clamping'));
		o.modalonly = true;

		o = sz.taboption('general', widgets.NetworkSelect, 'network', _('Covered networks'));
		o.modalonly = true;
		o.multiple = true;
		o.cfgvalue = function(section_id) {
			return uci.get('firewall', section_id, 'network');
		};
		o.write = function(section_id, formvalue) {
			const name = uci.get('firewall', section_id, 'name');
			const oldNetworks = fwx.toZoneList(this.cfgvalue(section_id)).slice().sort();
			const newNetworks = fwx.toZoneList(formvalue).slice().sort();
			if (oldNetworks.join(' ') === newNetworks.join(' '))
				return;

			const tasks = [fwmodel.getZone(name)];
			for (let netname of newNetworks) {
				tasks.push(network.getNetwork(netname).then(net => {
					return net || network.addNetwork(netname, { proto: 'none' });
				}));
			}

			return Promise.all(tasks).then(zoneNets => {
				if (zoneNets[0]) {
					zoneNets[0].clearNetworks();
					for (let i = 1; i < zoneNets.length; i++)
						zoneNets[0].addNetwork(zoneNets[i].getName());
				}
			});
		};

		o = sz.taboption('advanced', widgets.DeviceSelect, 'device', _('Covered devices'),
			_('Use this option to classify zone traffic by raw, non-<em>uci</em> managed network devices.'));
		o.modalonly = true;
		o.noaliases = true;
		o.multiple = true;

		o = sz.taboption('advanced', form.DynamicList, 'subnet', _('Covered subnets'),
			_('Use this option to classify zone traffic by source or destination subnet instead of networks or devices.'));
		o.datatype = 'neg(cidr("true"))';
		o.modalonly = true;
		o.multiple = true;

		o = sz.taboption('advanced', form.Flag, 'masq6', _('IPv6 Masquerading'),
			_('Enable IPv6 Masquerading (NAPT6) for outbound traffic on this zone.'));
		o.modalonly = true;

		o = sz.taboption('advanced', form.ListValue, 'family', _('Restrict to address family'));
		o.value('', _('IPv4 and IPv6'));
		o.value('ipv4', _('IPv4 only'));
		o.value('ipv6', _('IPv6 only'));
		o.modalonly = true;

		o = sz.taboption('advanced', form.DynamicList, 'masq_src', _('Restrict Masquerading to given source subnets'));
		o.datatype = 'list(neg(or(uciname,hostname,ipmask)))';
		o.placeholder = '0.0.0.0/0';
		o.modalonly = true;

		o = sz.taboption('advanced', form.DynamicList, 'masq_dest', _('Restrict Masquerading to given destination subnets'));
		o.datatype = 'list(neg(or(uciname,hostname,ipmask)))';
		o.placeholder = '0.0.0.0/0';
		o.modalonly = true;

		o = sz.taboption('advanced', form.MultiValue, 'log', _('Enable logging'),
			_('Log matched packets on the selected tables to syslog.'));
		o.modalonly = true;
		o.value('filter');
		o.value('mangle');
		o.placeholder = _('No table selected');
		const LOG_TABLES = { filter: 1, mangle: 2 };
		o.cfgvalue = function(section_id) {
			const bitfield = this.super('load', [section_id]) || this.default;
			return Object.keys(LOG_TABLES).filter(t => bitfield & LOG_TABLES[t]);
		};
		o.write = function(section_id, value) {
			const bitfield = L.toArray(value).reduce((acc, t) => acc | (LOG_TABLES[t] || 0), 0);
			return this.super('write', [section_id, bitfield]);
		};

		o = sz.taboption('advanced', form.Value, 'log_limit', _('Limit log messages'));
		o.depends({ log: [], '!reverse': true });
		o.placeholder = '10/minute';
		o.modalonly = true;

		o = sz.taboption('conntrack', form.Flag, 'masq_allow_invalid', _('Allow "invalid" traffic'),
			_('Do not install extra rules to reject forwarded traffic with conntrack state <em>invalid</em>.'));
		o.modalonly = true;

		o = sz.taboption('conntrack', form.Flag, 'auto_helper', _('Automatic helper assignment'),
			_('Automatically assign conntrack helpers based on traffic protocol and port'));
		o.default = o.enabled;
		o.modalonly = true;

		o = sz.taboption('conntrack', form.MultiValue, 'helper', _('Conntrack helpers'),
			_('Explicitly chooses allowed connection tracking helpers for zone traffic'));
		o.depends('auto_helper', '0');
		o.modalonly = true;
		for (let cth of ctHelpers)
			o.value(cth.name, E('span', {}, [cth.description, ' (', cth.name.toUpperCase(), ')']));

		/* 4. Zone Groups */
		const sg = m.section(form.GridSection, 'zone_group', _('Zone Groups'),
			_('Named collections of zones that can be referenced in forwardings, rules, port forwards, and NAT rules.'));
		sg.addremove = true;
		sg.anonymous = true;
		sg.sortable = true;
		sg.cloneable = true;
		sg.nodescriptions = true;

		sg.sectiontitle = function(section_id) {
			return uci.get('firewall', section_id, 'name') || section_id;
		};

		sg.handleRemove = function(section_id, ev) {
			const name = uci.get('firewall', section_id, 'name') || section_id;
			return fwxui.confirmSafeDelete(name, _('Zone Group'), () => {
				fwx.applySafeDelete(section_id, name);
				return this.map.save(null, true);
			});
		};

		o = sg.option(form.Value, 'name', _('Name'));
		o.modalonly = true;
		o.rmempty = false;
		o.datatype = 'ucifw4zonename';
		o.placeholder = _('trusted');
		o.validate = function(section_id, value) {
			if (!value)
				return _('Zone Group name is required');
			const taken = fwx.isZoneNameTaken(value, section_id);
			if (taken === 'zone')
				return _('A zone named "%s" already exists (zones and Zone Groups share one namespace)').format(value);
			if (taken === 'zone_group')
				return _('A Zone Group named "%s" already exists').format(value);
			return true;
		};
		o.write = function(section_id, formvalue) {
			const oldName = uci.get('firewall', section_id, 'name');
			uci.set('firewall', section_id, 'name', formvalue);
			if (oldName && oldName !== formvalue)
				fwx.renameZoneOrGroup(oldName, formvalue);
		};

		o = sg.option(form.DummyValue, '_members', _('Member Zones'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			const gMap = fwx.getZoneGroupMap();
			const zMap = fwx.getZoneMap();
			const gName = uci.get('firewall', sid, 'name') || sid;
			const grp = gMap[gName];
			const members = fwx.toZoneList(uci.get('firewall', sid, 'zone'));
			const badges = members.map(mName => {
				if (!zMap[mName]) {
					return fwxui.renderCapsule(_('Unknown'), mName, {
						variant: 'warn',
						hint: _('Zone "%s" does not exist').format(mName)
					});
				}
				return fwxui.renderZoneRefBadge(mName, '', gMap);
			});

			if (grp && grp.empty) {
				badges.push(fwxui.renderCapsule(_('Status'), _('Empty'), {
					variant: 'warn',
					hint: _('No valid member zones; referencing rules will be skipped by fw4')
				}));
			}
			else if (grp && !grp.enabled) {
				badges.push(fwxui.renderCapsule(_('Status'), _('Disabled'), {
					variant: 'warn',
					hint: _('Disabled Zone Group; referencing rules are suppressed')
				}));
			}

			return badges.length
				? fwxui.renderGroup('fwx-members-list', badges)
				: E('span', { class: 'fwx-muted' }, _('No zones'));
		};

		o = sg.option(fwxui.CBIZoneGroupSelect, 'zone', _('Member zones'));
		o.modalonly = true;
		o.multiple = true;
		o.allowgroups = false;
		o.allowany = false;
		o.allowlocal = false;
		o.forceList = true;
		o.optional = true;

		o = sg.option(form.Value, 'description', _('Description'));
		o.rmempty = true;
		o.placeholder = _('Optional description');

		o = sg.option(form.Flag, 'enabled', _('Enabled'));
		o.modalonly = false;
		o.default = o.enabled;
		o.rmempty = false;
		o.editable = true;

		/* 5. Zone Forwardings */
		const sf = m.section(form.GridSection, 'forwarding', _('Zone Forwardings'),
			_('Controls forwarded traffic between zones and Zone Groups. Intra-zone self-forwarding (A → A) is omitted when expanding groups.'));
		sf.addremove = true;
		sf.anonymous = true;
		sf.sortable = true;
		sf.cloneable = true;
		sf.nodescriptions = true;

		const fwdFilterBar = fwxui.createFilterBar({
			search: false,
			zones: true,
			ingressLabel: _('Source'),
			egressLabel: _('Destination'),
			allowAny: true,
			allowDevice: false,
			statusFilter: true
		});

		sf.sectiontitle = function(section_id) {
			const name = uci.get('firewall', section_id, 'name');
			if (name)
				return name;
			const src = fwx.toZoneList(uci.get('firewall', section_id, 'src')).join(', ') || '?';
			const dest = fwx.toZoneList(uci.get('firewall', section_id, 'dest')).join(', ') || '?';
			return `${src} ⇒ ${dest}`;
		};

		sf.handleAdd = function(ev) {
			const st = fwdFilterBar.getState();
			const config_name = this.uciconfig || this.map.config;
			const section_id = uci.add(config_name, this.sectiontype);

			if (st.ingress)
				fwx.writeZoneList(config_name, section_id, 'src', [st.ingress], false);
			if (st.egress)
				fwx.writeZoneList(config_name, section_id, 'dest', [st.egress], false);

			this.map.addedSection = section_id;
			this.renderMoreOptionsModal(section_id);
		};

		o = sf.option(form.Value, 'name', _('Name'));
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = _('Optional forwarding name');

		o = sf.option(form.DummyValue, '_family', _('Family'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			const f = (uci.get('firewall', sid, 'family') || '').toLowerCase();
			const label = f === 'ipv4' ? 'IPv4' : (f === 'ipv6' ? 'IPv6' : 'IPv4+IPv6');
			return fwxui.renderCapsule(_('Family'), label);
		};

		o = sf.option(form.ListValue, 'family', _('Restrict to address family'));
		o.modalonly = true;
		o.rmempty = true;
		o.value('', _('IPv4 and IPv6'));
		o.value('ipv4', _('IPv4 only'));
		o.value('ipv6', _('IPv6 only'));

		o = sf.option(form.DummyValue, '_src', _('Source'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return fwxui.renderZoneRefList(uci.get('firewall', sid, 'src'), '', null, _('Unspecified'));
		};

		o = sf.option(form.DummyValue, '_dest', _('Destination'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return fwxui.renderZoneRefList(uci.get('firewall', sid, 'dest'), '', null, _('Unspecified'));
		};

		const validateSameSingleForward = function(section_id) {
			const srcOpt = this.section.getOption('src');
			const destOpt = this.section.getOption('dest');
			if (!srcOpt || !destOpt)
				return true;
			const gMap = fwx.getZoneGroupMap();
			const sExp = fwx.expandZoneRefs(srcOpt.formvalue(section_id), gMap).filter(x => x !== '*');
			const dExp = fwx.expandZoneRefs(destOpt.formvalue(section_id), gMap).filter(x => x !== '*');
			if (sExp.length === 1 && dExp.length === 1 && sExp[0] === dExp[0])
				return _('Source and destination resolve only to the same zone "%s" (fw4 omits intra-zone self-forwarding; configure intra-zone policy on the Zone itself)').format(sExp[0]);
			return true;
		};

		o = sf.option(fwxui.CBIZoneGroupSelect, 'src', _('Source zone(s)'));
		o.modalonly = true;
		o.multiple = true;
		o.allowgroups = true;
		o.allowany = true;
		o.rmempty = false;
		o.validate = function(section_id, value) {
			if (!fwx.toZoneList(value).length)
				return _('At least one source zone or Zone Group is required');
			return validateSameSingleForward.call(this, section_id);
		};

		o = sf.option(fwxui.CBIZoneGroupSelect, 'dest', _('Destination zone(s)'));
		o.modalonly = true;
		o.multiple = true;
		o.allowgroups = true;
		o.allowany = true;
		o.rmempty = false;
		o.validate = function(section_id, value) {
			if (!fwx.toZoneList(value).length)
				return _('At least one destination zone or Zone Group is required');
			return validateSameSingleForward.call(this, section_id);
		};

		o = sf.option(form.Flag, 'enabled', _('Enabled'));
		o.modalonly = false;
		o.default = o.enabled;
		o.rmempty = false;
		o.editable = true;

		return m.render().then(mapDom => {
			const fwdSecEl = mapDom.querySelector('#cbi-firewall-forwarding');
			if (fwdSecEl && fwdSecEl.parentNode) {
				fwdSecEl.parentNode.insertBefore(fwdFilterBar.element, fwdSecEl);
				fwdFilterBar.bindSection(fwdSecEl, (sid, rowText, st) => {
					const gMap = fwx.getZoneGroupMap();
					if (st.ingress && !fwx.matchesZoneFilter(uci.get('firewall', sid, 'src'), st.ingress, st.includeAny, gMap))
						return false;
					if (st.egress && !fwx.matchesZoneFilter(uci.get('firewall', sid, 'dest'), st.egress, st.includeAny, gMap))
						return false;
					if (st.status) {
						const en = uci.get('firewall', sid, 'enabled') !== '0';
						if ((st.status === 'enabled') !== en)
							return false;
					}
					return true;
				});
			}

			let syncRaf = false;
			const scheduleDropdownSync = () => {
				if (syncRaf)
					return;
				syncRaf = true;
				requestAnimationFrame(() => {
					syncRaf = false;
					fwdFilterBar.syncZoneDropdowns();
					fwdFilterBar.apply();
				});
			};

			['#cbi-firewall-zone', '#cbi-firewall-zone_group'].forEach(sel => {
				const el = mapDom.querySelector(sel);
				if (el)
					new MutationObserver(scheduleDropdownSync).observe(el, { childList: true, subtree: true });
			});

			return mapDom;
		});
	}
});
