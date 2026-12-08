'use strict';
'require view';
'require dom';
'require poll';
'require form';
'require fs';
'require uci';
'require ui';
'require stunpunch.proxy_api as api';

var DEFAULT_STUN_SERVERS = [
	'stun.oncloud7.ch:3478',
	'stun.graftlab.com:3478',
	'stun.nextcloud.com:443',
	'stun.poetamatusel.org:3478',
	'stun.telviva.com:3478',
	'stun.eol.co.nz:3478',
	'stun.vomessen.de:3478',
	'stun.cope.es:3478',
	'stun.vavadating.com:3478',
	'stun.godatenow.com:3478',
	'stun.fitauto.ru:3478',
	'stun.voipia.net:3478',
	'stun.atagverwarming.nl:3478'
].join('\n');

function fmtKb(n) {
	n = Number(n || 0);
	if (!n)
		return '-';
	if (n < 1024)
		return n + ' KiB';
	return (n / 1024).toFixed(1) + ' MiB';
}

function renderTcpServers() {
	var box = E('div', { 'id': 'stunpunch-tcp-servers' }, [
		E('span', { 'class': 'cbi-input-text' }, _('Loading...'))
	]);

	function show(text) {
		while (box.firstChild)
			box.removeChild(box.firstChild);
		box.appendChild(E('div', { 'class': 'cbi-value-description' }, text));
	}

	fs.read_direct('/etc/stunpunch/priority', 'text').then(function(data) {
		var seen = [];

		(data || '').split('\n').forEach(function(line) {
			var p = line.trim().split(/\s+/);

			if (p.length >= 3 && p[2] === 'tcp' && p[0] && p[1]) {
				var server = '%s:%s'.format(p[0], p[1]);

				if (seen.indexOf(server) < 0)
					seen.push(server);
			}
		});

		while (box.firstChild)
			box.removeChild(box.firstChild);

		if (!seen.length) {
			box.appendChild(E('div', { 'class': 'cbi-value-description' }, [
				_('No records yet. A server is listed here after a TCP rule successfully learns its mapping over STUN/TCP.')
			]));
			return;
		}

		box.appendChild(E('div', { 'class': 'cbi-value-description' }, [
			_('Recorded on this device, not detected live.')
		]));

		seen.forEach(function(server) {
			box.appendChild(E('div', {
				'style': 'font-family:monospace;margin:3px 0'
			}, [ server ]));
		});
	}).catch(function() {
		show(_('No records yet. A server is listed here after a TCP rule successfully learns its mapping over STUN/TCP.'));
	});

	return box;
}

function renderOverviewSection(st, refreshFn) {
	st = st || {};
	var stats = st.stats || {};
	var cardStyle = 'flex:1 1 260px;padding:12px 14px;border:1px solid var(--border-color-medium,#d1d5db);border-radius:6px;background:var(--background-color-high,#fff);';
	var titleStyle = 'font-size:12px;color:var(--text-color-medium,#6b7280);margin-bottom:6px;font-weight:600;';
	var rowStyle = 'font-size:13px;line-height:1.65;color:var(--text-color-high,#1f2937);';

	var totalBytes = Number(stats.relay_bytes || 0) + Number(stats.proxy_bytes || 0);
	var activeConns = Number(stats.relay_tcp_active || 0) + Number(stats.relay_udp_active || 0) + Number(stats.proxy_active || 0);

	var runBadge;
	if (!st.enabled)
		runBadge = api.makeBadge('bad', _('已停用'));
	else if (st.running)
		runBadge = api.makeBadge('ok', _('运行中 (PID ') + (st.pid || '-') + ')');
	else if (st.on_demand_idle)
		runBadge = api.makeBadge('info', _('按需待命 (0 KiB RAM)'));
	else
		runBadge = api.makeBadge('warn', _('待重载'));

	var totalKb = Number(st.rss_kb || 0);
	var hasAnon = st.rss_anon_kb != null && isFinite(Number(st.rss_anon_kb)) && Number(st.rss_anon_kb) >= 0;
	var privKb = hasAnon ? Number(st.rss_anon_kb) : totalKb;
	var sharedKb = Math.max(0, totalKb - privKb);
	var memText = fmtKb(totalKb);
	if (hasAnon)
		memText += '（独占 ' + fmtKb(privKb) + ' / 共享 ' + fmtKb(sharedKb) + '）';
	var rssNode = st.running
		? E('div', {
			'title': _('常驻内存包含共享库与代码页；括号内为独占内存和共享库/代码页，两者合计等于常驻内存')
		}, _('常驻内存：') + memText)
		: E('div', {}, _('常驻内存：0 KiB'));

	var runServiceAction = function(act, modalTitle) {
		ui.showModal(modalTitle, [ E('p', { 'class': 'spinning' }, _('正在执行服务控制操作...')) ]);
		return api.action(act, '').then(function() {
			ui.hideModal();
			return uci.unload('stunpunch');
		}).then(function() {
			return uci.load('stunpunch');
		}).then(function() {
			if (typeof refreshFn === 'function')
				return refreshFn();
		}).catch(function(err) {
			ui.hideModal();
			ui.addNotification(null, E('p', _('操作失败：') + (err.message || err)), 'danger');
		});
	};

	return E('div', { 'class': 'cbi-section', 'style': 'padding:12px 14px;margin-bottom:12px;' }, [
		E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:12px;margin-bottom:10px;' }, [
			E('div', { 'style': cardStyle }, [
				E('div', { 'style': titleStyle }, _('运行状态与资源占用')),
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;margin-bottom:6px;' }, [
					runBadge,
					api.makeBadge(st.nft_active ? 'ok' : 'muted', st.nft_active ? _('nftables 已挂载') : _('无数据面规则'))
				]),
				E('div', { 'style': rowStyle }, [
					rssNode,
					E('div', {}, _('并发连接：') + activeConns + _('（反代 ') + (stats.proxy_active || 0) +
						' / TCP ' + (stats.relay_tcp_active || 0) + ' / UDP ' + (stats.relay_udp_active || 0) + '）'),
					E('div', {}, _('累计流量：') + api.formatBytes(totalBytes) + _(' · ACL 拦截：') + (stats.acl_drops || 0))
				])
			]),
			E('div', { 'style': cardStyle }, [
				E('div', { 'style': titleStyle }, _('网络地址与启用统计')),
				E('div', { 'style': rowStyle }, [
					E('div', { 'style': 'word-break:break-all;' }, [
						'IPv6: ',
						st.public_ipv6
							? E('var', {
								'style': 'cursor:pointer;text-decoration:underline;',
								'title': _('点击复制'),
								'click': function() { api.copyTextWithToast(st.public_ipv6, 'IPv6'); }
							}, st.public_ipv6)
							: _('未检测到公网 IPv6')
					]),
					E('div', {}, 'WAN IPv4: ' + (st.wan_ipv4 || '-') + ' · LAN: ' + (st.lan_cidr || '-')),
					E('div', {}, _('动态域名 ') + (st.ddns_total || 0) + _(' · 证书 ') + (st.cert_total || 0) +
						_(' · 反向代理 ') + (st.proxy_total || 0) + _(' · 端口转发 ') + (st.portfwd_total || 0))
				])
			])
		]),
		E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;' }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-apply',
				'click': function() { runServiceAction('reload', _('重载 STUN Punch 服务')); }
			}, _('启动 / 重载')),
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-reset',
				'click': function() { runServiceAction('stop', _('停止 STUN Punch 服务')); }
			}, _('停止服务')),
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': function() { api.triggerBackupDownload(); }
			}, _('导出备份 (.tar.gz)')),
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': function() { api.triggerBackupRestore(); }
			}, _('恢复备份 (.tar.gz)'))
		])
	]);
}

return view.extend({
	load: function() {
		return uci.load('stunpunch').then(function() {
			if (!uci.get('stunpunch', 'config'))
				uci.add('stunpunch', 'main', 'config');
			return api.status().catch(function() { return {}; });
		});
	},

	render: function(latestSt) {
		var m, s, s2, s3, o;
		var statusHost = E('div', {});
		var logPreEl = null;
		var autoLogRefresh = false;
		var pollBusy = false;

		latestSt = latestSt || {};

		function refreshStatus() {
			return api.status().then(function(st) {
				if (st) {
					latestSt = st;
					dom.content(statusHost, renderOverviewSection(st, refreshStatus));
				}
			}).catch(function() {});
		}

		dom.content(statusHost, renderOverviewSection(latestSt, refreshStatus));

		poll.add(function() {
			if (pollBusy) return;
			pollBusy = true;
			var jobs = [ refreshStatus() ];
			if (autoLogRefresh && logPreEl && logPreEl.offsetParent !== null) {
				jobs.push(api.logs(180).then(function(r) {
					if (r && r.logs != null)
						logPreEl.textContent = r.logs || _('暂无日志');
				}).catch(function() {}));
			}
			return Promise.all(jobs).finally(function() { pollBusy = false; });
		}, 10);

		var codeBoxStyle = 'max-height:320px;overflow:auto;padding:10px 12px;border-radius:6px;border:1px solid var(--border-color-medium,#d1d5db);background:var(--background-color-low,#f3f4f6);color:var(--text-color-highest,#111827);font-family:monospace;font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-all;';

		m = new form.Map('stunpunch',
			_('STUN Punch - 设置'),
			_('STUN Punch 核心、边缘网关与运行维护的统一设置页。'));
		m.tabbed = true;

		s = m.section(form.TypedSection, 'global', _('STUN 核心设置'));
		s.anonymous = true;

		o = s.option(form.Flag, 'enabled', _('Enable STUN Punch'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.TextValue, 'stun_server_raw', _('STUN Servers'));
		o.rows = 6;
		o.default = DEFAULT_STUN_SERVERS;
		o.placeholder = 'stun.miwifi.com:3478\nstun.cloudflare.com:3478';
		o.description = _('Paste one or more servers, one per line or separated by spaces/commas. Format host:port. They are tried in order; at least two are needed to tell symmetric NAT apart.');

		o = s.option(form.Value, 'interval', _('Keepalive Interval (seconds)'));
		o.datatype = 'range(5,300)';
		o.default = '25';
		o.description = _('How often the mapping is refreshed. Lower values survive shorter NAT timeouts but generate more traffic.');

		o = s.option(form.Flag, 'auto_keepalive', _('Automatic Keepalive'));
		o.default = '1';
		o.description = _('Keep the configured manual interval at startup. A separate UDP/TCP probe measures the actual mapping lifetime in the background. The automatic value is applied only when it is longer than the manual value; a shorter measurement keeps the manual value as the floor.');

		o = s.option(form.Value, 'nat_interval', _('NAT Re-detection Interval (seconds)'));
		o.datatype = 'uinteger';
		o.default = '1800';

		o = s.option(form.Value, 'max_peers', _('Max UDP Peers per Rule'));
		o.datatype = 'range(1,64)';
		o.default = '16';

		o = s.option(form.Value, 'max_conns', _('Max TCP Connections per Rule'));
		o.datatype = 'range(1,64)';
		o.default = '8';

		o = s.option(form.Flag, 'firewall_auto', _('Automatic Firewall Rules'));
		o.default = '1';
		o.description = _('Accept the channel ports in the firewall automatically. The rules are added through UCI and removed again when the service stops. Kernel DNAT fast path also requires this option.');

		o = s.option(form.DummyValue, '_tcp_servers', _('本机验证过的 TCP STUN 服务器'));
		o.renderWidget = renderTcpServers;

		s2 = m.section(form.NamedSection, 'config', 'edge', _('边缘网关设置'),
			_('以下参数影响内置的反向代理、动态域名、ACME 证书与端口转发，不影响 STUN 核心。'));
		s2.addremove = false;
		s2.anonymous = true;

		o = s2.option(form.Flag, 'enabled', _('启用边缘网关'),
			_('仅启用动态域名或纯 nftables 转发时守护进程保持按需待命；启用反向代理或跨栈转发时自动常驻。'));
		o.rmempty = false;

		o = s2.option(form.Value, 'ddns_interval', _('DDNS 定时检测间隔 (分钟)'));
		o.datatype = 'range(1,59)';
		o.default = '5';

		api.addAcmeRenewalOptions(s2, form);

		o = s2.option(form.Value, 'acme_email', _('默认 ACME 邮箱 (可选)'));
		o.optional = true;
		o.placeholder = 'admin@example.com';

		o = s2.option(form.Value, 'tcp_idle', _('TCP 连接空闲超时 (秒)'));
		o.datatype = 'range(30,7200)';
		o.default = '300';

		o = s2.option(form.Value, 'udp_idle', _('UDP 会话空闲超时 (秒)'));
		o.datatype = 'range(15,1800)';
		o.default = '120';

		o = s2.option(form.DynamicList, 'custom_suffix', _('多级公共后缀识别表'),
			_('用于准确拆分多级根域名后缀（如 com.cn、eu.org、dpdns.org）。'));
		o.placeholder = 'com.cn';

		s3 = m.section(form.NamedSection, 'config', 'manage', _('服务状态'),
			_('查看运行状态、服务控制、配置备份与日志诊断。'));
		s3.addremove = false;
		s3.anonymous = true;

		o = s3.option(form.DummyValue, '_status_panel', _('运行概览'));
		o.rawhtml = true;
		o.cfgvalue = function() { return statusHost; };

		o = s3.option(form.DummyValue, '_backup_panel', _('配置备份'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return E('div', { 'style': 'line-height:1.6;' }, [
				E('div', { 'style': 'margin-bottom:10px;font-size:13px;color:var(--text-color-medium,#6b7280);' },
					_('完整打包 /etc/config/stunpunch 与 /etc/stunpunch/edge（含全部 SSL 证书与私钥）为标准 .tar.gz 归档；支持刷机或更换设备后一键恢复。')),
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-action',
						'click': function(ev) { ev.preventDefault(); api.triggerBackupDownload(); }
					}, _('下载 .tar.gz 备份包')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'click': function(ev) { ev.preventDefault(); api.triggerBackupRestore(); }
					}, _('上传恢复 .tar.gz 备份包'))
				])
			]);
		};

		o = s3.option(form.DummyValue, '_log_panel', _('运行日志'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			var pre = E('pre', { 'style': codeBoxStyle }, _('正在读取日志...'));
			logPreEl = pre;

			var autoCb = E('input', {
				'type': 'checkbox',
				'style': 'margin-right:4px;vertical-align:middle;',
				'change': function() { autoLogRefresh = !!autoCb.checked; }
			});

			return E('div', {}, [
				E('div', { 'style': 'margin-bottom:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'click': function(ev) {
							ev.preventDefault();
							api.logs(200).then(function(r) { pre.textContent = (r && r.logs) || _('暂无日志'); });
						}
					}, _('刷新')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-reset',
						'click': function(ev) {
							ev.preventDefault();
							api.action('clear_logs', '').then(function() { pre.textContent = _('日志已清空'); });
						}
					}, _('清空')),
					E('label', { 'style': 'font-size:12px;cursor:pointer;' }, [ autoCb, _('自动刷新') ])
				]),
				pre
			]);
		};

		o = s3.option(form.DummyValue, '_diag_panel', _('数据面与防火墙自检'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			var dpre = E('pre', { 'style': codeBoxStyle },
				_('点击“执行自检”查看 stunpunchd 套接字监听、fw4 放行规则及 table inet stunpunch_edge 状态...'));
			return E('div', {}, [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'style': 'margin-bottom:8px;',
					'click': function(ev) {
						ev.preventDefault();
						dpre.textContent = _('正在采集进程、监听套接字与 nftables 规则...');
						api.diag().then(function(r) { dpre.textContent = (r && r.diag) || _('无输出'); });
					}
				}, _('执行自检')),
				dpre
			]);
		};

		return m.render().then(function(formEl) {
			api.bindAcmeRenewalLinkage(formEl, 'config');
			api.logs(150).then(function(r) {
				if (logPreEl) logPreEl.textContent = (r && r.logs) || _('暂无日志');
			}).catch(function() {});
			return formEl;
		});
	}
});
