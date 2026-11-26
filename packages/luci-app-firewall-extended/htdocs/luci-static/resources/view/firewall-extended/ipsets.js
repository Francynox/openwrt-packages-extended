'use strict';
'require view';
'require uci';
'require form';
'require tools.firewall-extended-ui as fwxui';

const MAX_INLINE_ENTRIES = 5;

function renderIpsetDetails(sid) {
	const items = [];
	const entries = L.toArray(uci.get('firewall', sid, 'entry'));

	entries.slice(0, MAX_INLINE_ENTRIES).forEach(e => {
		items.push(fwxui.renderCapsule(_('Entry'), e));
	});

	if (entries.length > MAX_INLINE_ENTRIES) {
		const rest = entries.slice(MAX_INLINE_ENTRIES);
		items.push(fwxui.renderCapsule(null, _('+ %d more').format(rest.length), {
			variant: 'info',
			hint: rest.join('\n')
		}));
	}

	const loadfile = uci.get('firewall', sid, 'loadfile');
	if (loadfile)
		items.push(fwxui.renderCapsule(_('File'), loadfile));

	const maxelem = uci.get('firewall', sid, 'maxelem');
	if (maxelem)
		items.push(fwxui.renderCapsule(_('Max Elem'), maxelem));

	const timeout = uci.get('firewall', sid, 'timeout');
	if (timeout && timeout !== '0')
		items.push(fwxui.renderCapsule(_('Timeout'), timeout + 's'));

	if (uci.get('firewall', sid, 'counters') === '1')
		items.push(fwxui.renderCapsule(_('Counters'), _('Enabled'), { variant: 'accept' }));

	if (items.length === 0)
		return E('span', { class: 'fwx-muted' }, _('No entries'));

	return fwxui.renderGroup('fwx-ipset-details', items);
}

return view.extend({
	load() {
		return uci.load('firewall');
	},

	render() {
		fwxui.ensureStylesheet();

		const m = new form.Map('firewall', _('Firewall - IP Sets'),
			_('firewall4 supports referencing and creating IP sets to simplify matching large address lists. Port ranges in ipsets are unsupported by firewall4.'));

		const filterBar = fwxui.createFilterBar({
			search: true,
			searchPlaceholder: _('Search name, comment, match field, entry...'),
			zones: false,
			familyOptions: [
				{ value: 'ipv4', label: 'IPv4' },
				{ value: 'ipv6', label: 'IPv6' },
				{ value: 'any', label: _('IPv4+IPv6') }
			],
			statusFilter: true
		});

		const s = m.section(form.GridSection, 'ipset', _('IP Sets'));
		s.addremove = true;
		s.anonymous = true;
		s.sortable = true;
		s.cloneable = true;
		s.nodescriptions = true;

		s.sectiontitle = function(section_id) {
			const name = uci.get('firewall', section_id, 'name') || _('Unnamed set');
			const comment = uci.get('firewall', section_id, 'comment');
			return comment ? `${name} (${comment})` : name;
		};

		s.handleAdd = function(ev) {
			const st = filterBar.getState();
			const config_name = this.uciconfig || this.map.config;
			const section_id = uci.add(config_name, this.sectiontype);

			uci.set(config_name, section_id, 'family', st.family || 'ipv4');
			this.map.addedSection = section_id;
			this.renderMoreOptionsModal(section_id);
		};

		let o;

		o = s.option(form.Value, 'name', _('Name'));
		o.optional = false;
		o.rmempty = false;
		o.placeholder = _('Unnamed set');
		o.modalonly = true;
		o.validate = (section_id, value) => /^[a-zA-Z_.][a-zA-Z0-9/_.-]*$/.test(value) || _('Invalid set name');

		o = s.option(form.Value, 'comment', _('Comment'));
		o.placeholder = _('Comment');
		o.modalonly = true;
		o.rmempty = true;

		o = s.option(form.DummyValue, '_family', _('Family'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			const f = (uci.get('firewall', sid, 'family') || 'ipv4').toLowerCase();
			const label = f === 'any' ? 'IPv4+IPv6' : (f === 'ipv6' ? 'IPv6' : 'IPv4');
			return fwxui.renderCapsule(_('Family'), label);
		};

		o = s.option(form.ListValue, 'family', _('Family'));
		o.value('any', _('IPv4 and IPv6'));
		o.value('ipv4', _('IPv4'));
		o.value('ipv6', _('IPv6'));
		o.default = 'ipv4';
		o.modalonly = true;

		o = s.option(form.DummyValue, '_match', _('Packet Field Match'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			const mVal = L.toArray(uci.get('firewall', sid, 'match'));
			return mVal.length
				? fwxui.renderGroup('fwx-match-list', mVal.map(v => fwxui.renderCapsule(_('Match'), v)))
				: E('span', { class: 'fwx-muted' }, _('None'));
		};

		o = s.option(form.DynamicList, 'match', _('Packet Field Match'),
			_('Packet fields to match upon.<br />' +
			  'Syntax: <em>direction_datatype</em>. e.g.: <code>src_port, dest_net</code>.<br />' +
			  'Directions: <code>src, dst</code>. Datatypes: <code>ip, port, mac, net</code>.<br />' +
			  'Direction prefixes are optional.'));
		o.value('ip', _('ip: IP addr'));
		o.value('port', _('port: Port'));
		o.value('mac', _('mac: MAC addr'));
		o.value('net', _('net: (sub)net'));
		o.value('src_ip', _('src_ip: Source IP'));
		o.value('src_port', _('src_port: Source Port'));
		o.value('src_mac', _('src_mac: Source MAC addr'));
		o.value('src_net', _('src_net: Source (sub)net'));
		o.value('dest_ip', _('dest_ip: Destination IP'));
		o.value('dest_port', _('dest_port: Destination Port'));
		o.value('dest_mac', _('dest_mac: Destination MAC addr'));
		o.value('dest_net', _('dest_net: Destination (sub)net'));
		o.optional = false;
		o.rmempty = false;
		o.modalonly = true;

		o = s.option(form.DummyValue, '_details', _('Details'));
		o.modalonly = false;
		o.textvalue = function(sid) {
			return renderIpsetDetails(sid);
		};

		o = s.option(form.DynamicList, 'entry', _('IPs/Networks/MACs'),
			_('macaddr|ip[/cidr]'));
		o.datatype = 'or(ipaddr,macaddr)';
		o.rmempty = true;
		o.modalonly = true;

		o = s.option(form.Value, 'maxelem', _('Max Entries'),
			_('up to 65536 entries.'));
		o.datatype = 'port';
		o.modalonly = true;
		o.rmempty = true;

		o = s.option(form.FileUpload, 'loadfile', _('Include File'),
			_('Path to file of CIDRs, subnets, host IPs, etc.'));
		o.root_directory = '/etc/luci-uploads';
		o.enable_delete = true;
		o.enable_upload = true;
		o.datatype = 'file';
		o.rmempty = true;
		o.modalonly = true;

		o = s.option(form.Value, 'timeout', _('Timeout'),
			_('Unit: seconds. Default <code>0</code> means the entry is added permanently to the set.<br />Max: 2147483 seconds.'));
		o.placeholder = _('0');
		o.modalonly = true;
		o.rmempty = true;

		o = s.option(form.Flag, 'counters', _('Counters'),
			_('Enables packet and byte count tracking for the set.'));
		o.modalonly = true;
		o.rmempty = true;
		o.default = o.disabled;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = o.enabled;
		o.editable = true;
		o.modalonly = false;

		return m.render().then(mapDom => {
			const secEl = mapDom.querySelector('#cbi-firewall-ipset');
			if (secEl && secEl.parentNode) {
				secEl.parentNode.insertBefore(filterBar.element, secEl);
				filterBar.bindSection(secEl, (sid, rowText, st) => {
					if (st.query) {
						const entriesText = L.toArray(uci.get('firewall', sid, 'entry')).join(' ').toLowerCase();
						if (rowText.indexOf(st.query) === -1 && entriesText.indexOf(st.query) === -1)
							return false;
					}
					if (st.family) {
						const f = (uci.get('firewall', sid, 'family') || 'ipv4').toLowerCase();
						if (f !== st.family)
							return false;
					}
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
