'use strict';
'require view';
'require dom';
'require poll';
'require form';
'require fs';
'require ui';
'require network';
'require uci';
'require stunpunch.proxy_api as api';

var STATUS_FILE = '/var/run/stunpunch/status.json';

function readLiveStatus() {
	return fs.read_direct(STATUS_FILE, 'json').catch(function() {
		return { rules: [] };
	});
}

function fmtAgo(ts) {
	if (!ts)
		return '-';

	var d = Math.floor(Date.now() / 1000) - Number(ts);

	if (!isFinite(d) || d < 0)
		return '-';
	if (d < 5)
		return _('刚刚');
	if (d < 60)
		return _('%d 秒前').format(d);
	if (d < 3600)
		return _('%d 分钟前').format(Math.floor(d / 60));
	if (d < 86400)
		return _('%d 小时前').format(Math.floor(d / 3600));
	return _('%d 天前').format(Math.floor(d / 86400));
}

function renderNatPanel(status, onDetect) {
	var nat = (status && status.nat) || {};
	var type = nat.type || '';
	var tone = 'muted';
	var label = nat.type_text || type || _('未检测');

	if (type === 'none' || type === 'full_cone')
		tone = 'ok';
	else if (type === 'cone')
		tone = 'warn';
	else if (type === 'symmetric' || type === 'blocked')
		tone = 'bad';

	var addr = nat.public_ip
		? E('strong', { 'style': 'font-family:monospace;font-size:12px;' },
			'%s:%d'.format(nat.public_ip, nat.public_port || 0))
		: E('span', { 'style': 'color:#999' }, [ '-' ]);

	return E('div', {
		'class': 'cbi-section',
		'style': 'padding:12px 14px;margin-bottom:12px;'
	}, [
		E('div', { 'style': 'display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:10px;' }, [
			E('div', { 'style': 'display:flex;align-items:center;flex-wrap:wrap;gap:10px;font-size:13px;' }, [
				E('span', { 'style': 'font-weight:600;' }, _('NAT 状态')),
				api.makeBadge(tone, label),
				E('span', {}, [ _('公网地址：'), addr ]),
				E('span', { 'style': 'color:#666;' }, [ _('检测：') + fmtAgo(nat.tested_at) ]),
				nat.server
					? E('span', { 'style': 'color:#666;font-size:12px;' }, [ _('经由 %s').format(nat.server) ])
					: ''
			]),
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': function(ev) {
					ev.preventDefault();
					onDetect();
				}
			}, _('重新检测 NAT'))
		]),
		nat.detail
			? E('div', { 'style': 'margin-top:6px;color:#666;font-size:12px;' }, [ nat.detail ])
			: ''
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			network.getDevices(),
			network.getNetworks(),
			uci.load('stunpunch'),
			api.status().catch(function() { return {}; }),
			readLiveStatus()
		]);
	},

	render: function(data) {
		var m, s, o;
		var devices = data[0] || [];
		var networks = data[1] || [];
		var latestSt = data[3] || {};
		var latestLive = data[4] || { rules: [] };
		var names = {};

		function remember(name, label) {
			if (!name)
				return;
			if (!names[name])
				names[name] = [];
			if (label && names[name].indexOf(label) < 0)
				names[name].push(label);
		}

		function randomPort() {
			var used = {};

			uci.sections('stunpunch', 'rule', function(section) {
				if (section.listen_port)
					used[section.listen_port] = true;
			});

			for (var i = 0; i < 100; i++) {
				var port = 20000 + Math.floor(Math.random() * 40000);
				if (!used[port])
					return '' + port;
			}
			return '' + (20000 + Math.floor(Math.random() * 40000));
		}

		devices.forEach(function(dev) {
			remember(dev.getName(), null);
		});

		networks.forEach(function(net) {
			var dev = null, devname = null;
			try {
				dev = net.getL3Device();
			} catch (e) {}
			if (dev)
				devname = dev.getName();
			if (!devname) {
				try {
					devname = net.getIfname();
				} catch (e) {}
			}
			remember(devname, net.getName());
		});

		/* Keep values already stored in the configuration visible even when
		 * the interface is currently down or has been renamed. */
		uci.sections('stunpunch', 'rule', function(section) {
			remember(section.bind_device, null);
		});

		function findLiveRule(section_id) {
			var list = (latestLive && latestLive.rules) || [];
			var port = uci.get('stunpunch', section_id, 'listen_port');
			var proto = uci.get('stunpunch', section_id, 'proto') || 'udp';
			var name = uci.get('stunpunch', section_id, 'name') || '';
			var i;

			/* Port + protocol is the most reliable key when a rule has an
			 * explicit channel port.  Fall back to the display name for
			 * auto-allocated ports that are not visible in UCI yet. */
			if (port) {
				for (i = 0; i < list.length; i++) {
					if (String(list[i].listen_port) === String(port) &&
					    String(list[i].proto) === proto)
						return list[i];
				}
			}

			if (name) {
				for (i = 0; i < list.length; i++) {
					if (list[i].name === name)
						return list[i];
				}
			}

			return null;
		}

		function ruleStateBadge(section_id) {
			var enabled = uci.get('stunpunch', section_id, 'enabled') !== '0';
			var live = findLiveRule(section_id);
			var tone = 'muted';
			var label = _('已停用');
			var title = null;

			if (enabled) {
				if (!latestSt.enabled) {
					tone = 'warn';
					label = _('服务未启用');
				}
				else if (!latestSt.running) {
					tone = 'warn';
					label = _('服务未运行');
				}
				else if (!live) {
					tone = 'warn';
					label = _('待应用');
				}
				else if (live.state === 'ok') {
					tone = 'ok';
					label = _('在线');
				}
				else if (live.state === 'warn') {
					tone = 'warn';
					label = _('异常');
				}
				else {
					tone = 'bad';
					label = _('错误');
				}

				if (live && live.last_error)
					title = live.last_error;
			}

			return api.makeBadge(tone, label, title ? { 'title': title } : null);
		}

		function renderRuleCell(section_id) {
			var proto = (uci.get('stunpunch', section_id, 'proto') || 'udp').toUpperCase();
			var port = uci.get('stunpunch', section_id, 'listen_port') || _('自动');

			return E('div', { 'style': 'display:flex;align-items:center;flex-wrap:wrap;gap:6px;' }, [
				E('span', {}, proto + ' :' + port),
				ruleStateBadge(section_id)
			]);
		}

		function renderTargetCell(section_id) {
			var host = uci.get('stunpunch', section_id, 'target_host') || '';
			var port = uci.get('stunpunch', section_id, 'target_port') || '-';

			if (!host)
				return E('span', { 'style': 'color:#999' }, [ '-' ]);

			return E('span', {}, host + ':' + port);
		}

		function renderMappingCell(section_id) {
			var enabled = uci.get('stunpunch', section_id, 'enabled') !== '0';
			var live = findLiveRule(section_id);

			if (!enabled || !live || !live.mapped_port)
				return E('span', { 'style': 'color:#999' }, [ '-' ]);

			var via = live.mapped_via || 'stun';
			var viaLabel = via === 'direct' ? _('直出') : (via === 'upnp' ? 'UPnP' : 'STUN');
			var viaTone = via === 'upnp' ? 'info' : (via === 'direct' ? 'ok' : 'ok');

			return E('div', { 'style': 'display:flex;flex-direction:column;align-items:flex-start;gap:3px;' }, [
				E('strong', { 'style': 'font-family:monospace;font-size:12px;word-break:break-all;' },
					'%s:%d'.format(live.mapped_ip || '?', live.mapped_port)),
				api.makeBadge(viaTone, viaLabel)
			]);
		}

		function renderPathCell(section_id) {
			var fastPath = uci.get('stunpunch', section_id, 'fast_path') !== '0';
			var forward = uci.get('stunpunch', section_id, 'forward') !== '0';
			var out = [];

			if (fastPath)
				out.push(api.makeBadge('info', 'DNAT'));
			if (forward)
				out.push(api.makeBadge('ok', _('内置转发')));

			if (!out.length)
				out.push(api.makeBadge('warn', _('无转发')));

			return E('div', { 'style': 'display:flex;align-items:center;flex-wrap:wrap;gap:4px;' }, out);
		}

		function runNatTest() {
			ui.showModal(_('NAT 类型检测'), [
				E('p', { 'class': 'spinning' }, _('正在检测 NAT 类型和公网映射...'))
			]);

			return fs.exec('/usr/sbin/stunpunchd', [ '--nat-test', '--json' ]).then(function(res) {
				var output = (res && res.stdout) ? res.stdout.trim() : '';
				var nat;

				try {
					nat = JSON.parse(output);
				} catch (e) {
					throw new Error(output || _('检测失败，请检查日志。'));
				}

				nat.tested_at = nat.tested_at || Math.floor(Date.now() / 1000);
				latestLive = Object.assign({}, latestLive, { nat: nat });
				if (natHost)
					dom.content(natHost, renderNatPanel(latestLive, runNatTest));

				ui.showModal(_('NAT 类型检测'), [
					E('div', {}, [
						E('p', {}, [ _('NAT 类型：'), E('strong', {}, [ nat.type_text || nat.type || _('未知') ]) ]),
						E('p', {}, [ _('公网地址：'),
							E('strong', {}, [ '%s:%d'.format(nat.public_ip || '?', nat.public_port || 0) ]) ]),
						E('p', {}, [ _('STUN 服务器：') + (nat.server || '-') ]),
						nat.detail ? E('p', { 'style': 'color:#666' }, [ nat.detail ]) : ''
					]),
					E('div', { 'class': 'right' }, [
						E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, _('关闭'))
					])
				]);
			}).catch(function(e) {
				ui.addNotification(null, E('p', {}, [
					_('检测失败：') + (e.message || e)
				]), 'warning');
			});
		}

		var topHost = E('div', {}, [ api.renderStatusBar(latestSt) ]);
		var natHost = E('div', {}, [ renderNatPanel(latestLive, runNatTest) ]);

		var refreshLive = function() {
			return Promise.all([
				api.status().catch(function() { return {}; }),
				readLiveStatus()
			]).then(function(res) {
				latestSt = res[0] || {};
				latestLive = res[1] || { rules: [] };

				if (topHost)
					dom.content(topHost, api.renderStatusBar(latestSt));
				if (natHost)
					dom.content(natHost, renderNatPanel(latestLive, runNatTest));

				if (!document.querySelector('body.modal-overlay-active')) {
					document.querySelectorAll('td[data-name="_rule_col"], td[data-name="_mapped_col"]').forEach(function(td) {
						var tr = td.closest('tr[data-sid]');
						if (!tr)
							return;
						var sid = tr.getAttribute('data-sid');
						if (td.getAttribute('data-name') === '_rule_col')
							dom.content(td, renderRuleCell(sid));
						else
							dom.content(td, renderMappingCell(sid));
					});
				}
			});
		};

		poll.add(refreshLive, 10);

		m = new form.Map('stunpunch',
			_('STUN 穿透规则'),
			_('每条规则通过 STUN 维持一个 NAT 映射，并把发现的公网端口转发到内网服务。通道端口留空时，保存后自动分配空闲端口。'));

		s = m.section(form.GridSection, 'rule', _('穿透规则'));
		s.addremove = true;
		s.anonymous = true;
		s.sortable = true;
		s.cloneable = true;
		s.filterrow = true;
		s.nodescriptions = true;
		s.addbtntitle = _('添加穿透规则');
		s.modaltitle = function(section_id) {
			var nm = uci.get('stunpunch', section_id, 'name');
			return _('穿透规则') + (nm ? (' — ' + nm) : '');
		};

		s.tab('basic', _('基本设置'));
		s.tab('advanced', _('连接与转发'));
		s.tab('upnp', _('UPnP 上游映射'));

		o = s.taboption('basic', form.Flag, 'enabled', _('启用'));
		o.default = '1';
		o.editable = true;

		o = s.taboption('basic', form.Value, 'name', _('规则名称'));
		o.rmempty = false;
		o.placeholder = 'nas';

		o = s.option(form.DummyValue, '_rule_col', _('通道端口 / 状态'));
		o.modalonly = false;
		o.textvalue = renderRuleCell;

		o = s.taboption('basic', form.ListValue, 'proto', _('协议'));
		o.value('udp', 'UDP');
		o.value('tcp', 'TCP');
		o.default = 'udp';
		o.rmempty = false;
		o.modalonly = true;
		o.description = _('UDP 适用于绝大多数锥形 NAT；TCP 打洞为实验性功能，需要出站连接能够维持映射的锥形 NAT。');

		o = s.taboption('basic', form.Value, 'listen_port', _('通道端口'));
		o.datatype = 'port';
		o.placeholder = _('自动分配');
		o.rmempty = true;
		o.modalonly = true;
		o.description = _('用于维持 NAT 映射的本地端口；留空保存时自动分配一个空闲端口。');
		o.remove = function(section_id) {
			uci.set('stunpunch', section_id, 'listen_port', randomPort());
		};

		o = s.taboption('basic', form.Value, 'target_host', _('内网目标地址'));
		o.rmempty = false;
		o.placeholder = '192.168.1.100';
		o.modalonly = true;
		o.description = _('要暴露的内网服务 IPv4 地址或主机名。');
		api.populateHostChoices(o, latestSt);

		o = s.taboption('basic', form.Value, 'target_port', _('内网目标端口'));
		o.datatype = 'port';
		o.rmempty = false;
		o.placeholder = '80';
		o.modalonly = true;

		o = s.option(form.DummyValue, '_target_col', _('内网目标'));
		o.modalonly = false;
		o.textvalue = renderTargetCell;

		o = s.option(form.DummyValue, '_mapped_col', _('公网映射'));
		o.modalonly = false;
		o.textvalue = renderMappingCell;

		o = s.option(form.DummyValue, '_path_col', _('转发方式'));
		o.modalonly = false;
		o.textvalue = renderPathCell;

		o = s.taboption('advanced', form.Flag, 'forward', _('启用内置转发'));
		o.default = '1';
		o.modalonly = true;
		o.description = _('将通道流量转发到内网目标；仅使用内核 DNAT 时可关闭。');

		o = s.taboption('advanced', form.Flag, 'fast_path', _('内核 DNAT 直通'));
		o.default = '1';
		o.modalonly = true;
		o.description = _('由防火墙把通道端口直接 DNAT 到内网目标，守护进程只负责 STUN 与保活。匹配整个 WAN 防火墙区域，无需绑定接口；目标需能解析到 IPv4。');

		o = s.taboption('advanced', form.Value, 'bind_ip', _('绑定源地址（可选）'));
		o.datatype = 'ip4addr';
		o.rmempty = true;
		o.optional = true;
		o.modalonly = true;
		o.description = _('多 WAN 场景下指定 STUN 发包的源地址。');

		o = s.taboption('advanced', form.ListValue, 'bind_device', _('绑定出口接口（可选）'));
		o.rmempty = true;
		o.optional = true;
		o.modalonly = true;
		o.value('', _('自动（默认路由）'));
		Object.keys(names).sort().forEach(function(name) {
			var aliases = names[name];
			var label = aliases.length
				? aliases.join('/').toUpperCase() + ' (' + name + ')'
				: name;
			o.value(name, label);
		});
		o.description = _('留空使用默认路由；多 WAN 时选择正确的出口接口，PPPoE 请选择 pppoe-wan。');

		o = s.taboption('upnp', form.Flag, 'upnp', _('向上游 UPnP 申请映射'));
		o.default = '0';
		o.rmempty = false;
		o.modalonly = true;
		o.description = _('通过上游光猫或路由器的 UPnP IGD 打开外部端口，适用于二级 NAT 下的 TCP；需要上游开启 UPnP。');

		o = s.taboption('upnp', form.Value, 'upnp_ext_port', _('外部端口（可选）'));
		o.datatype = 'port';
		o.rmempty = true;
		o.optional = true;
		o.placeholder = _('与通道端口相同');
		o.modalonly = true;
		o.depends('upnp', '1');
		o.description = _('向 UPnP IGD 请求的外部端口；留空则使用通道端口。');

		return m.render().then(function(formEl) {
			return E('div', {}, [ topHost, natHost, formEl ]);
		});
	}
});
