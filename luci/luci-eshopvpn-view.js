'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require fs';
'require poll';
'require ui';

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: ['name'],
	expect: { '': {} }
});

function getServiceStatus() {
	return Promise.all([
		L.resolveDefault(callServiceList('eshopvpn'), {}),
		L.resolveDefault(fs.read('/tmp/eshopvpn.port'), '')
	]).then(function(res) {
		var isRunning = false;
		try {
			var svc = res[0] && res[0].eshopvpn;
			if (svc && svc.instances) {
				var keys = Object.keys(svc.instances);
				for (var i = 0; i < keys.length; i++) {
					if (svc.instances[keys[i]] && svc.instances[keys[i]].running) {
						isRunning = true;
						break;
					}
				}
			}
		} catch (e) {}

		var activePort = String(res[1] || '').trim();
		if (!/^\d+$/.test(activePort)) {
			activePort = '';
		}

		return {
			running: isRunning,
			activePort: activePort
		};
	}).catch(function() {
		return {
			running: false,
			activePort: ''
		};
	});
}

function buildPanelURL(port) {
	var host = window.location.hostname || '192.168.1.1';
	if (host.indexOf(':') !== -1 && host.charAt(0) !== '[') {
		host = '[' + host + ']';
	}
	return 'http://' + host + ':' + (port || '2017');
}

function renderStatusBanner(st, configuredPort) {
	var effectivePort = st.activePort || configuredPort || '2017';
	var panelURL = buildPanelURL(effectivePort);

	var badgeStyle = st.running
		? 'display:inline-block;padding:6px 14px;border-radius:999px;background:rgba(22,163,74,0.14);border:1px solid rgba(22,163,74,0.45);color:#16a34a;font-weight:700;font-size:13.5px;'
		: 'display:inline-block;padding:6px 14px;border-radius:999px;background:rgba(220,38,38,0.14);border:1px solid rgba(220,38,38,0.45);color:#dc2626;font-weight:700;font-size:13.5px;';

	var statusText = st.running ? _('eshopvpn RUNNING') : _('eshopvpn NOT RUNNING');
	var portInfo = st.running
		? (_('Active Web Port') + ': ' + effectivePort + ' (' + panelURL + ')')
		: _('Service is currently stopped');

	var btnAttrs = {
		'class': 'btn cbi-button cbi-button-apply',
		'style': 'font-weight:700;padding:7px 16px;',
		'type': 'button',
		'click': function() {
			if (st.running) {
				window.open(panelURL, '_blank', 'noopener,noreferrer');
			}
		}
	};
	if (!st.running) {
		btnAttrs.disabled = 'disabled';
		btnAttrs.title = _('Enable and start eshopvpn first to open the Web Panel');
	}

	return E('div', {
		'class': 'cbi-section',
		'style': 'padding:16px 18px;margin-bottom:16px;'
	}, [
		E('div', {
			'style': 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;'
		}, [
			E('div', { 'style': 'display:flex;flex-direction:column;gap:6px;' }, [
				E('div', {}, [
					E('span', { 'style': badgeStyle }, statusText)
				]),
				E('div', { 'style': 'font-size:12.5px;opacity:0.8;' }, portInfo)
			]),
			E('div', {}, [
				E('button', btnAttrs, _('Open eshopvpn Web Panel'))
			])
		])
	]);
}

function formatActivePortStatus(st) {
	if (st && st.running && st.activePort) {
		return st.activePort + ' (' + _('Running') + ')';
	}
	return _('Not running');
}

function updateStatusDOM(st) {
	var cfgPort = uci.get('eshopvpn', 'config', 'port') || '2017';
	var hostEl = document.getElementById('eshopvpn_status_host');
	if (hostEl) {
		L.dom.content(hostEl, renderStatusBanner(st, cfgPort));
	}
	var noteEl = document.getElementById('eshopvpn_active_port_note');
	if (noteEl) {
		noteEl.textContent = formatActivePortStatus(st);
	}
}

return view.extend({
	load: function() {
		return Promise.all([
			L.resolveDefault(uci.load('eshopvpn'), null),
			getServiceStatus()
		]);
	},

	render: function(data) {
		var initialStatus = (data && data[1]) ? data[1] : { running: false, activePort: '' };
		var configuredPort = uci.get('eshopvpn', 'config', 'port') || '2017';
		var m, s, o;

		m = new form.Map('eshopvpn', _('eshopvpn'),
			_('Lightweight OpenWrt Xray-Core & nftables TProxy Manager. Developer: @aass554411 · Channel: t.me/eshop_2'));

		s = m.section(form.NamedSection, 'config', 'eshopvpn');
		s.anonymous = true;
		s.addremove = false;
		s.render = L.bind(function(viewObj, section_id) {
			return form.NamedSection.prototype.render.apply(this, [section_id]).then(function(node) {
				var bannerHost = E('div', { 'id': 'eshopvpn_status_host' }, [
					renderStatusBanner(initialStatus, configuredPort)
				]);
				return E('div', {}, [bannerHost, node]);
			});
		}, s, this);

		o = s.option(form.Flag, 'enabled', _('Enable'),
			_('Enable eshopvpn service and start automatically on boot. Uncheck and click Save & Apply to completely stop eshopvpn, xray-core, and TProxy rules.'));
		o.default = '1';
		o.rmempty = false;

		var activePortText = formatActivePortStatus(initialStatus);

		o = s.option(form.Value, 'port', _('Listening Port'),
			_('Default: 2017. Automatically falls back to the next free port if busy and writes the active port to /tmp/eshopvpn.port.'));
		o.datatype = 'port';
		o.default = '2017';
		o.placeholder = '2017';
		o.rmempty = false;

		o = s.option(form.DummyValue, '_active_port', _('Active Port'));
		o.renderWidget = function() {
			return E('div', {
				'id': 'eshopvpn_active_port_note',
				'style': 'padding:6px 0;font-weight:700;'
			}, activePortText);
		};

		poll.add(function() {
			return getServiceStatus().then(function(st) {
				updateStatusDOM(st);
			}).catch(function() {});
		}, 3);

		return m.render();
	},

	handleSaveApply: function(ev, mode) {
		return this.handleSave(ev).then(function() {
			var pending = uci.changes();
			var hasPendingChanges = !!(pending && pending.eshopvpn && Object.keys(pending.eshopvpn).length > 0);

			return Promise.resolve(ui.changes.apply(mode == '0')).then(function() {
				// ucitrack + procd_add_reload_trigger already reload /etc/init.d/eshopvpn when UCI changed;
				// only invoke reload explicitly when no UCI diff was pending.
				if (!hasPendingChanges) {
					return L.resolveDefault(fs.exec('/etc/init.d/eshopvpn', ['reload']), null);
				}
				return null;
			}).then(function() {
				return getServiceStatus();
			}).then(function(st) {
				updateStatusDOM(st);
			});
		});
	}
});
