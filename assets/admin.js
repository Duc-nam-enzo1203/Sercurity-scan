(function ($) {
	'use strict';

	let currentReport = VSS_DATA.lastReport || null;
	let quarantineList = VSS_DATA.quarantine || [];
	let ignoredFiles = VSS_DATA.ignoredFiles || {};
	let currentSettings = VSS_DATA.settings || {};
	let currentDbStats = VSS_DATA.dbStats || {};
	const I18N = VSS_DATA.i18n || {};

	function t(key, ...args) {
		let str = I18N[key] !== undefined ? I18N[key] : key;
		args.forEach((arg, idx) => {
			str = str.replace('{' + idx + '}', esc(arg));
		});
		return str;
	}

	function tHtml(key, ...args) {
		let str = I18N[key] !== undefined ? I18N[key] : key;
		args.forEach((arg, idx) => {
			str = str.replace('{' + idx + '}', esc(arg));
		});
		return str;
	}

	function esc(str) {
		if (str === null || str === undefined) return '';
		return String(str)
			.replace(/&/g, '&amp;')
			.replace(/</g, '&lt;')
			.replace(/>/g, '&gt;')
			.replace(/"/g, '&quot;')
			.replace(/'/g, '&#039;');
	}

	function setProgress(pct, label) {
		$('#vss-progress-box').show();
		$('#vss-progress-bar').css('width', Math.min(100, Math.max(0, pct)) + '%');
		$('#vss-progress-pct').text(Math.round(pct) + '%');
		$('#vss-progress-label').text(label);
	}

	function ajaxCall(action, data) {
		return $.post(VSS_DATA.ajaxUrl, $.extend({ action: action, nonce: VSS_DATA.nonce }, data || {}));
	}

	async function runFullScan() {
		const $btn = $('#vss-start-scan');
		$btn.prop('disabled', true);

		const report = {
			files: { total: 0, findings: [], locked: [], recent: [] },
			core: null,
			forensics: null,
			audit: null,
		};

		let currentStage = 'init';

		try {
			let totalFiles = 0;

			if (currentSettings.scan_malware !== false) {
				currentStage = 'prepare_files';
				setProgress(5, t('prep_files'));
				const prep = await ajaxCall('vss_run_stage', { stage: 'prepare_files' });
				totalFiles = prep.data.total_files || 0;
				report.files.total = totalFiles;

				let offset = 0;
				const limit = 120;
				let done = false;

				while (!done) {
					currentStage = 'scan_files_batch@' + offset;
					const batch = await ajaxCall('vss_scan_files_batch', { offset: offset, limit: limit });
					const d = batch.data;
					if (d.findings && d.findings.length) report.files.findings.push(...d.findings);
					if (d.locked && d.locked.length) report.files.locked.push(...d.locked);
					if (d.recent && d.recent.length) report.files.recent.push(...d.recent);

					offset = d.processed;
					done = !!d.done;
					const filePct = totalFiles > 0 ? (offset / totalFiles) * 55 : 55;
					setProgress(5 + filePct, t('scanning_files', offset, totalFiles));
				}

				report.files.recent.sort((a, b) => a.age_days - b.age_days);
				report.files.recent = report.files.recent.slice(0, 120);
			}

			if (currentSettings.scan_core !== false) {
				currentStage = 'core_integrity';
				setProgress(65, t('scanning_core'));
				const coreRes = await ajaxCall('vss_run_stage', { stage: 'core_integrity' });
				report.core = coreRes.data;
			}

			if (currentSettings.scan_forensics !== false) {
				currentStage = 'forensics';
				setProgress(80, t('scanning_forensics'));
				const forRes = await ajaxCall('vss_run_stage', { stage: 'forensics' });
				report.forensics = forRes.data;
			}

			if (currentSettings.scan_audit !== false) {
				currentStage = 'security_audit';
				setProgress(92, t('scanning_audit'));
				const auditRes = await ajaxCall('vss_run_stage', { stage: 'security_audit' });
				report.audit = auditRes.data;
			}

			currentStage = 'save_report';
			setProgress(98, t('saving_report'));
			const jsonStr = JSON.stringify(report);
			const b64Report = btoa(unescape(encodeURIComponent(jsonStr)));
			const saved = await ajaxCall('vss_save_report', { report_b64: b64Report });
			report.scanned_at = saved.data.scanned_at;

			currentReport = report;
			renderAll();
			setProgress(100, t('scan_done', totalFiles, report.scanned_at));
		} catch (err) {
			console.error('VSS Scan Error at ' + currentStage + ':', err);
			let detail = ' [' + currentStage;
			if (err && typeof err.status !== 'undefined') {
				detail += ' / HTTP ' + err.status;
			}
			detail += ']';
			if (err && err.responseJSON && err.responseJSON.data && err.responseJSON.data.message) {
				detail += ' — ' + err.responseJSON.data.message;
			}
			setProgress(100, t('scan_error') + detail);
		} finally {
			$btn.prop('disabled', false);
		}
	}

	function renderAll() {
		renderDbOptimizeTab();
		renderQuarantine();
		renderSettingsTab();
		if (!currentReport) {
			$('#tab-malware').html(`<div class="vss-empty">${tHtml('no_data')}</div>`);
			return;
		}

		$('#vss-export-btn').show();

		const findings = currentReport.files.findings || [];
		const locked = currentReport.files.locked || [];
		const core = currentReport.core || {};
		const forensics = currentReport.forensics || {};
		const audit = currentReport.audit || {};

		const critCount = findings.filter(f => f.severity === 'critical').length;
		const warnCount =
			findings.filter(f => f.severity !== 'critical').length +
			(core.modified_core ? core.modified_core.length : 0) +
			(core.unknown_core ? core.unknown_core.length : 0) +
			(forensics.db_injections ? forensics.db_injections.length : 0) +
			(forensics.users && forensics.users.anomalies ? forensics.users.anomalies.length : 0);

		$('#vss-cnt-critical').text(critCount);
		$('#vss-cnt-locked').text(locked.length);
		$('#vss-cnt-warnings').text(warnCount);

		const score = audit.score !== undefined ? parseInt(audit.score, 10) : null;
		$('#vss-security-score').text(score !== null ? score + '/100' : '—');
		if (score !== null) {
			const circ = 113.1;
			const offset = circ - (circ * Math.max(0, Math.min(100, score))) / 100;
			const ringColor = score >= 80 ? '#16a34a' : (score >= 50 ? '#d97706' : '#dc2626');
			$('#vss-score-arc').css({ 'stroke-dashoffset': offset, stroke: ringColor });
		}

		const $dot = $('#vss-global-dot');
		$dot.removeClass('vss-dot-neutral vss-dot-ok vss-dot-warn vss-dot-danger');
		if (critCount > 0 || locked.length > 0) {
			$dot.addClass('vss-dot-danger');
		} else if (warnCount > 0) {
			$dot.addClass('vss-dot-warn');
		} else {
			$dot.addClass('vss-dot-ok');
		}

		renderMalwareTab();
		renderCoreTab();
		renderForensicsTab();
		renderAuditTab();
	}

	function renderMalwareTab() {
		const findings = currentReport.files.findings || [];
		const recent = currentReport.files.recent || [];
		let html = '';

		html += `<div class="vss-section-title">${t('malware_sec_title', findings.length)}</div>`;
		if (!findings.length) {
			html += `<div class="vss-empty">${esc(t('no_malware'))}</div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_severity'))}</th><th>${esc(t('th_file'))}</th><th>${esc(t('th_details'))}</th><th>${esc(t('th_perms_mtime'))}</th><th>${esc(t('th_actions'))}</th></tr></thead><tbody>`;
			findings.forEach(f => {
				html += `<tr>
					<td><span class="vss-badge vss-badge-${esc(f.severity)}">${esc(f.severity)}</span></td>
					<td><strong>${esc(f.file)}</strong>${f.line ? ' (' + esc(t('line')) + ' ' + esc(f.line) + ')' : ''}</td>
					<td>${esc(f.message)}${f.snippet ? '<code class="vss-snippet">' + esc(f.snippet) + '</code>' : ''}</td>
					<td>chmod: <code>${esc(f.perms)}</code><br><small>${esc(f.mtime)}</small></td>
					<td>
						<button class="button button-small vss-btn-inspect" data-file="${esc(f.file)}">${esc(t('inspect_code'))}</button>
						<button class="button button-small vss-btn-quarantine" data-file="${esc(f.file)}">${esc(t('quarantine'))}</button>
						<button class="button button-small vss-btn-ignore" data-file="${esc(f.file)}">${esc(t('ignore_file'))}</button>
					</td>
				</tr>`;
			});
			html += '</tbody></table>';
		}

		html += `<div class="vss-section-title">${t('recent_sec_title', recent.length)}</div>`;
		if (!recent.length) {
			html += `<div class="vss-empty">${esc(t('no_recent'))}</div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_file'))}</th><th>${esc(t('th_age'))}</th><th>${esc(t('th_mtime'))}</th><th>${esc(t('th_ctime'))}</th><th>${esc(t('th_perms'))}</th><th>${esc(t('th_view'))}</th></tr></thead><tbody>`;
			recent.forEach(r => {
				html += `<tr>
					<td>${esc(r.file)}</td>
					<td>${r.within7d ? '<span class="vss-badge vss-badge-high">' + esc(r.age_days) + 'd</span>' : esc(r.age_days) + 'd'}</td>
					<td>${esc(r.mtime)}</td>
					<td>${esc(r.ctime)}</td>
					<td><code>${esc(r.perms)}</code></td>
					<td><button class="button button-small vss-btn-inspect" data-file="${esc(r.file)}">${esc(t('th_view'))}</button></td>
				</tr>`;
			});
			html += '</tbody></table>';
		}

		$('#tab-malware').html(html);
	}

	function renderCoreTab() {
		const c = currentReport.core || {};
		let html = `<p>${tHtml('wp_version_line', c.wp_version, c.locale, c.api_status)}</p>`;

		const mod = c.modified_core || [];
		html += `<div class="vss-section-title">${t('mod_core_title', mod.length)}</div>`;
		if (!mod.length) {
			html += `<div class="vss-empty">${esc(t('no_mod_core'))}</div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_file'))}</th><th>${esc(t('th_reason'))}</th><th>${esc(t('th_actions'))}</th></tr></thead><tbody>`;
			mod.forEach(m => {
				html += `<tr><td><strong>${esc(m.file)}</strong></td><td>${esc(m.reason)}</td><td><button class="button button-small vss-btn-inspect" data-file="${esc(m.file)}">${esc(t('inspect_code'))}</button></td></tr>`;
			});
			html += '</tbody></table>';
		}

		const unk = c.unknown_core || [];
		html += `<div class="vss-section-title">${t('unk_core_title', unk.length)}</div>`;
		if (!unk.length) {
			html += `<div class="vss-empty">${esc(t('no_unk_core'))}</div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_file'))}</th><th>${esc(t('th_mtime'))}</th><th>${esc(t('th_size'))}</th><th>${esc(t('th_actions'))}</th></tr></thead><tbody>`;
			unk.forEach(u => {
				html += `<tr><td><strong>${esc(u.file)}</strong></td><td>${esc(u.mtime)}</td><td>${esc(u.size)} B</td><td><button class="button button-small vss-btn-inspect" data-file="${esc(u.file)}">${esc(t('th_view'))}</button> <button class="button button-small vss-btn-quarantine" data-file="${esc(u.file)}">${esc(t('quarantine'))}</button></td></tr>`;
			});
			html += '</tbody></table>';
		}

		const dropins = c.dropins || [];
		const mu = c.mu_plugins || [];
		html += `<div class="vss-section-title">${t('dropins_mu_title', dropins.length, mu.length)}</div>`;
		if (!dropins.length && !mu.length) {
			html += `<div class="vss-empty">${esc(t('no_dropins_mu'))}</div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_type'))}</th><th>${esc(t('th_file'))}</th><th>${esc(t('th_mtime'))}</th><th>${esc(t('th_actions'))}</th></tr></thead><tbody>`;
			dropins.forEach(d => {
				html += `<tr><td>Drop-in</td><td>${esc(d.file)}</td><td>${esc(d.mtime)}</td><td><button class="button button-small vss-btn-inspect" data-file="${esc(d.file)}">${esc(t('th_view'))}</button></td></tr>`;
			});
			mu.forEach(m => {
				html += `<tr><td>MU-Plugin</td><td>${esc(m.file)}</td><td>${esc(m.mtime)}</td><td>${m.type === 'file' ? '<button class="button button-small vss-btn-inspect" data-file="' + esc(m.file) + '">' + esc(t('th_view')) + '</button>' : esc(t('folder'))}</td></tr>`;
			});
			html += '</tbody></table>';
		}

		const fim = c.fim || {};
		html += `<div class="vss-section-title">${esc(t('fim_title'))}</div>`;
		if (!fim.has_baseline) {
			html += `<div class="vss-empty">${esc(t('fim_no_baseline'))}</div>`;
		} else if (!fim.changes || !fim.changes.length) {
			html += `<div class="notice notice-success inline"><p>${esc(t('fim_all_clean', fim.captured_at))}</p></div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_status'))}</th><th>${esc(t('th_file'))}</th><th>${esc(t('th_details'))}</th></tr></thead><tbody>`;
			fim.changes.forEach(ch => {
				html += `<tr><td><span class="vss-badge vss-badge-critical">${esc(ch.status)}</span></td><td><code>${esc(ch.file)}</code></td><td>${esc(ch.details)}</td></tr>`;
			});
			html += '</tbody></table>';
		}

		$('#tab-core').html(html);
	}

	function renderForensicsTab() {
		const f = currentReport.forensics || {};
		const users = f.users || {};
		const options = f.options || {};
		const cron = f.cron || {};
		const dbInj = f.db_injections || [];
		const sgs = f.sgs_logs || {};
		const diskLogs = f.disk_logs || [];

		let html = '';

		html += `<div class="vss-section-title">${t('users_sec_title', (users.privileged_users || []).length)}</div>`;
		if (users.anomalies && users.anomalies.length) {
			users.anomalies.forEach(a => {
				html += `<div class="notice notice-error inline"><p>${esc(a)}</p></div>`;
			});
		}
		html += `<table class="widefat striped"><thead><tr><th>ID</th><th>${esc(t('th_username'))}</th><th>${esc(t('th_email'))}</th><th>${esc(t('th_roles'))}</th><th>${esc(t('th_registered'))}</th><th>${esc(t('th_sessions'))}</th></tr></thead><tbody>`;
		(users.privileged_users || []).forEach(u => {
			html += `<tr><td>${esc(u.id)}</td><td><strong>${esc(u.login)}</strong></td><td>${esc(u.email)}</td><td>${esc(u.roles)}</td><td>${esc(u.registered)} ${u.is_recent ? '<span class="vss-badge vss-badge-high">' + esc(t('badge_new')) + '</span>' : ''}</td><td>${esc(u.sessions)}</td></tr>`;
		});
		html += '</tbody></table>';

		html += `<div class="vss-section-title">${t('options_cron_title')}</div>`;
		html += `<p>SiteURL: <code>${esc(options.siteurl)}</code> | Home: <code>${esc(options.home)}</code> | Admin Email: <code>${esc(options.admin_email)}</code></p>`;
		if (options.anomalies && options.anomalies.length) {
			options.anomalies.forEach(a => {
				html += `<div class="notice notice-warning inline"><p>${esc(a)}</p></div>`;
			});
		}
		const suspCron = cron.suspicious || [];
		html += `<p>${tHtml('cron_summary', cron.total_hooks, suspCron.length)}</p>`;
		if (suspCron.length) {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_cron_hook'))}</th><th>${esc(t('th_next_run'))}</th></tr></thead><tbody>`;
			suspCron.forEach(c => {
				html += `<tr><td><code>${esc(c.hook)}</code></td><td>${esc(c.next_run)}</td></tr>`;
			});
			html += '</tbody></table>';
		}

		html += `<div class="vss-section-title">${t('db_inj_title', dbInj.length)}</div>`;
		if (!dbInj.length) {
			html += `<div class="vss-empty">${tHtml('no_db_inj')}</div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_table'))}</th><th>ID</th><th>${esc(t('th_type'))}</th><th>${esc(t('th_title'))}</th><th>${esc(t('th_reason'))}</th><th>${esc(t('th_actions'))}</th></tr></thead><tbody>`;
			dbInj.forEach(d => {
				html += `<tr><td><code>${esc(d.table)}</code></td><td>${esc(d.id)}</td><td>${esc(d.type)}</td><td>${esc(d.title)}</td><td>${esc(d.reason)}</td><td><button class="button button-small vss-btn-inspect-db" data-table="${esc(d.table)}" data-id="${esc(d.id)}" data-title="${esc(d.title)}">${esc(t('inspect_code'))}</button></td></tr>`;
			});
			html += '</tbody></table>';
		}

		html += `<div class="vss-section-title">${t('sgs_logs_title')}</div>`;
		if (!sgs.available) {
			html += `<div class="vss-empty">${esc(sgs.message)}</div>`;
		} else {
			html += `<p>${tHtml('sgs_summary', sgs.total_events, sgs.earliest, sgs.latest)}</p>`;
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_time_utc'))}</th><th>IP</th><th>Code</th><th>Action</th><th>${esc(t('th_desc'))}</th></tr></thead><tbody>`;
			(sgs.recent_events || []).slice(0, 30).forEach(ev => {
				const dt = ev.ts ? new Date(parseInt(ev.ts, 10) * 1000).toISOString().replace('T', ' ').slice(0, 19) : '';
				html += `<tr><td>${esc(dt)}</td><td><code>${esc(ev.ip || '')}</code></td><td>${esc(ev.code)}</td><td>${esc(ev.action)}</td><td>${esc(ev.description)}</td></tr>`;
			});
			html += '</tbody></table>';
		}

		const vssLogs = f.vss_logs || [];
		html += `<div class="vss-section-title">${t('vss_logs_title', vssLogs.length)}</div>`;
		if (!vssLogs.length) {
			html += `<div class="vss-empty">${esc(t('no_vss_logs'))}</div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_time_utc'))}</th><th>${esc(t('th_type'))}</th><th>IP</th><th>${esc(t('th_details'))}</th></tr></thead><tbody>`;
			vssLogs.slice(0, 50).forEach(ev => {
				html += `<tr><td>${esc(ev.time)}</td><td><code>${esc(ev.type)}</code></td><td><code>${esc(ev.ip)}</code></td><td>${esc(ev.detail)}</td></tr>`;
			});
			html += '</tbody></table>';
		}

		if (diskLogs.length) {
			html += `<div class="vss-section-title">${esc(t('disk_logs_title'))}</div>`;
			diskLogs.forEach(l => {
				html += `<p><strong>${esc(l.file)}</strong> (${esc(l.size_bytes)} bytes, ${esc(l.mtime)})</p>`;
				html += `<pre class="vss-snippet">${esc((l.tail_lines || []).join('\n'))}</pre>`;
			});
		}

		$('#tab-forensics').html(html);
	}

	function renderAuditTab() {
		const a = currentReport.audit || {};
		const checks = a.checks || [];
		let html = `<p>${tHtml('audit_score_line', a.score)}</p>`;
		html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_status'))}</th><th>${esc(t('th_check'))}</th><th>${esc(t('th_current'))}</th><th>${esc(t('th_recommendation'))}</th></tr></thead><tbody>`;
		checks.forEach(c => {
			html += `<tr>
				<td><span class="vss-badge vss-badge-${esc(c.status)}">${esc(c.status)}</span></td>
				<td><strong>${esc(c.title)}</strong></td>
				<td><code>${esc(c.current)}</code></td>
				<td>${esc(c.recommendation)}</td>
			</tr>`;
		});
		html += '</tbody></table>';
		$('#tab-audit').html(html);
	}

	function renderQuarantine() {
		let html = `<div class="vss-section-title">${t('quarantine_title', quarantineList.length)}</div>`;
		if (!quarantineList.length) {
			html += `<div class="vss-empty">${esc(t('no_quarantine'))}</div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_orig_path'))}</th><th>${esc(t('th_orig_perms'))}</th><th>${esc(t('th_quarantined_at'))}</th><th>${esc(t('th_actions'))}</th></tr></thead><tbody>`;
			quarantineList.forEach(q => {
				html += `<tr>
					<td><code>${esc(q.original_rel)}</code></td>
					<td><code>${esc(q.original_perms)}</code></td>
					<td>${esc(q.quarantined_at)}</td>
					<td>
						<button class="button button-small vss-btn-restore" data-id="${esc(q.id)}">${esc(t('restore'))}</button>
						<button class="button button-small button-link-delete vss-btn-delete-q" data-id="${esc(q.id)}">${esc(t('delete_forever'))}</button>
					</td>
				</tr>`;
			});
			html += '</tbody></table>';
		}

		const ignKeys = Object.keys(ignoredFiles || {});
		html += `<div class="vss-section-title" style="margin-top:24px;">${t('ignored_title', ignKeys.length)}</div>`;
		if (!ignKeys.length) {
			html += `<div class="vss-empty">${esc(t('no_ignored'))}</div>`;
		} else {
			html += `<table class="widefat striped"><thead><tr><th>${esc(t('th_file'))}</th><th>${esc(t('th_sha256'))}</th><th>${esc(t('th_ignored_at'))}</th><th>${esc(t('th_actions'))}</th></tr></thead><tbody>`;
			ignKeys.forEach(rel => {
				const item = ignoredFiles[rel] || {};
				const shortHash = item.sha256 ? item.sha256.slice(0, 16) + '...' : '';
				html += `<tr>
					<td><code>${esc(rel)}</code></td>
					<td><code title="${esc(item.sha256 || '')}">${esc(shortHash)}</code></td>
					<td>${esc(item.ignored_at || '')}</td>
					<td><button class="button button-small vss-btn-unignore" data-file="${esc(rel)}">${esc(t('unignore_file'))}</button></td>
				</tr>`;
			});
			html += '</tbody></table>';
		}

		$('#tab-quarantine').html(html);
	}

	function toggleRow(key, titleKey, descKey) {
		const checked = currentSettings[key] ? 'checked' : '';
		return `<div class="vss-toggle-row">
			<div>
				<strong>${esc(t(titleKey))}</strong>
				<span class="vss-toggle-desc">${esc(t(descKey))}</span>
			</div>
			<label class="vss-switch">
				<input type="checkbox" class="vss-setting-toggle" data-key="${esc(key)}" ${checked}>
				<span class="vss-slider"></span>
			</label>
		</div>`;
	}

	function renderSettingsTab() {
		const curLang = currentSettings.ui_language || 'auto';
		let html = '<div class="vss-settings-grid">';

		html += `<div class="vss-setting-group"><h3>${esc(t('grp_hardening'))}</h3>`;
		html += toggleRow('block_file_edit', 't_block_file_edit', 'd_block_file_edit');
		html += toggleRow('block_plugin_mods', 't_block_plugin_mods', 'd_block_plugin_mods');
		html += toggleRow('login_rate_limit', 't_login_rate_limit', 'd_login_rate_limit');
		html += toggleRow('trust_proxy_headers', 't_trust_proxy', 'd_trust_proxy');
		html += toggleRow('disable_xmlrpc', 't_disable_xmlrpc', 'd_disable_xmlrpc');
		html += toggleRow('block_rest_users', 't_block_rest_users', 'd_block_rest_users');
		html += toggleRow('block_author_enum', 't_block_author_enum', 'd_block_author_enum');
		html += toggleRow('protect_uploads_htaccess', 't_protect_uploads', 'd_protect_uploads');
		html += toggleRow('hide_wp_version_headers', 't_hide_wp_headers', 'd_hide_wp_headers');
		html += toggleRow('enable_activity_log', 't_enable_act_log', 'd_enable_act_log');
		html += toggleRow('enable_scheduled_scan', 't_scheduled_scan', 'd_scheduled_scan');
		html += `<div class="vss-toggle-row">
			<div>
				<strong>${esc(t('alert_email_label'))}</strong>
				<span class="vss-toggle-desc">${esc(t('alert_email_desc'))}</span>
			</div>
			<input type="email" id="vss-alert-email" class="regular-text" style="max-width:220px;" value="${esc(currentSettings.alert_email || '')}" placeholder="admin@domain.com">
		</div>`;
		html += toggleRow('hide_update_notices', 't_hide_updates', 'd_hide_updates');
		html += toggleRow('hide_admin_nags', 't_hide_admin_nags', 'd_hide_admin_nags');
		html += toggleRow('protect_self_plugin', 't_protect_self', 'd_protect_self');
		html += `<div class="vss-toggle-row">
			<div>
				<strong>${esc(t('owner_email_label'))}</strong>
				<span class="vss-toggle-desc">${esc(t('owner_email_desc'))}</span>
			</div>
			<input type="email" id="vss-owner-email" class="regular-text" style="max-width:220px;" value="${esc(currentSettings.owner_email || '')}" placeholder="tech@domain.com">
		</div>`;
		const capProv = currentSettings.login_captcha_provider || 'none';
		html += `<div class="vss-toggle-row">
			<div>
				<strong>${esc(t('captcha_prov_label'))}</strong>
				<span class="vss-toggle-desc">${esc(t('captcha_prov_desc'))}</span>
			</div>
			<select id="vss-captcha-provider">
				<option value="none" ${capProv === 'none' ? 'selected' : ''}>${esc(t('captcha_none'))}</option>
				<option value="turnstile" ${capProv === 'turnstile' ? 'selected' : ''}>Cloudflare Turnstile</option>
				<option value="recaptcha" ${capProv === 'recaptcha' ? 'selected' : ''}>Google reCAPTCHA v2</option>
			</select>
		</div>`;
		html += `<div class="vss-toggle-row">
			<div><strong>${esc(t('captcha_site_key'))}</strong></div>
			<input type="text" id="vss-captcha-site-key" class="regular-text" style="max-width:220px;" value="${esc(currentSettings.login_captcha_site_key || '')}" placeholder="0x4AAA...">
		</div>`;
		html += `<div class="vss-toggle-row">
			<div><strong>${esc(t('captcha_secret_key'))}</strong></div>
			<input type="password" id="vss-captcha-secret-key" class="regular-text" style="max-width:220px;" value="${esc(currentSettings.login_captcha_secret_key || '')}" placeholder="0x4AAA...">
		</div>`;
		html += '</div>';

		html += `<div class="vss-setting-group"><h3>${esc(t('grp_scan_scope'))}</h3>`;
		html += toggleRow('scan_malware', 't_scan_malware', 'd_scan_malware');
		html += toggleRow('scan_core', 't_scan_core', 'd_scan_core');
		html += toggleRow('scan_forensics', 't_scan_forensics', 'd_scan_forensics');
		html += toggleRow('scan_audit', 't_scan_audit', 'd_scan_audit');
		html += toggleRow('reduce_false_positives', 't_reduce_fp', 'd_reduce_fp');

		html += `<h3 style="margin-top:18px;">${esc(t('grp_antispam'))} <span class="vss-badge vss-badge-pass" style="margin-left:6px;">${esc(t('antispam_blocked_lbl'))}: ${esc(VSS_DATA.antispamBlocked || 0)}</span></h3>`;
		html += toggleRow('antispam_comments', 't_antispam_comments', 'd_antispam_comments');
		const spamAct = currentSettings.antispam_action || 'block';
		html += `<div class="vss-toggle-row">
			<div>
				<strong>${esc(t('antispam_action_lbl'))}</strong>
				<span class="vss-toggle-desc">${esc(t('antispam_action_desc'))}</span>
			</div>
			<select id="vss-antispam-action">
				<option value="block" ${spamAct === 'block' ? 'selected' : ''}>${esc(t('antispam_act_block'))}</option>
				<option value="spam" ${spamAct === 'spam' ? 'selected' : ''}>${esc(t('antispam_act_spam'))}</option>
			</select>
		</div>`;
		html += toggleRow('antispam_disable_pingbacks', 't_antispam_pingbacks', 'd_antispam_pingbacks');
		html += toggleRow('antispam_remove_comment_url', 't_antispam_url', 'd_antispam_url');
		html += toggleRow('antispam_block_rest_comments', 't_antispam_rest', 'd_antispam_rest');
		const maxLinks = typeof currentSettings.antispam_max_links !== 'undefined' ? String(currentSettings.antispam_max_links) : '1';
		html += `<div class="vss-toggle-row">
			<div>
				<strong>${esc(t('antispam_links_lbl'))}</strong>
				<span class="vss-toggle-desc">${esc(t('antispam_links_desc'))}</span>
			</div>
			<select id="vss-antispam-max-links">
				<option value="0" ${maxLinks === '0' ? 'selected' : ''}>0</option>
				<option value="1" ${maxLinks === '1' ? 'selected' : ''}>1</option>
				<option value="2" ${maxLinks === '2' ? 'selected' : ''}>2</option>
				<option value="3" ${maxLinks === '3' ? 'selected' : ''}>3</option>
				<option value="-1" ${maxLinks === '-1' ? 'selected' : ''}>${esc(t('antispam_links_unlim'))}</option>
			</select>
		</div>`;
		html += toggleRow('antispam_rate_limit', 't_antispam_rate', 'd_antispam_rate');
		html += toggleRow('antispam_block_keywords', 't_antispam_kw', 'd_antispam_kw');
		html += `<div class="vss-toggle-row" style="flex-direction:column;align-items:stretch;gap:6px;">
			<div><strong>${esc(t('antispam_custom_kw'))}</strong></div>
			<textarea id="vss-antispam-custom-kw" rows="2" class="large-text" placeholder="casino, bet88, t.me/...">${esc(currentSettings.antispam_custom_keywords || '')}</textarea>
		</div>`;
		html += toggleRow('antispam_comment_captcha', 't_antispam_captcha', 'd_antispam_captcha');
		html += toggleRow('antispam_registration', 't_antispam_reg', 'd_antispam_reg');
		html += toggleRow('antispam_disable_comments', 't_antispam_disable', 'd_antispam_disable');

		html += `<h3 style="margin-top:18px;">${esc(t('grp_language'))}</h3>`;
		html += `<div class="vss-toggle-row">
			<div>
				<strong>${esc(t('lang_label'))}</strong>
				<span class="vss-toggle-desc">${esc(t('lang_desc'))}</span>
			</div>
			<select id="vss-ui-language">
				<option value="auto" ${curLang === 'auto' ? 'selected' : ''}>${esc(t('lang_auto'))}</option>
				<option value="en_US" ${curLang === 'en_US' ? 'selected' : ''}>English</option>
				<option value="vi" ${curLang === 'vi' ? 'selected' : ''}>Tiếng Việt</option>
			</select>
		</div>`;
		html += '</div>';

		html += '</div>';
		html += `<p style="margin-top:20px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
			<button type="button" id="vss-save-settings" class="vss-btn vss-btn-primary">${esc(t('save_settings'))}</button>
			<button type="button" id="vss-capture-fim" class="vss-btn vss-btn-secondary">${esc(t('btn_capture_fim'))}</button>
			<span id="vss-settings-status" style="margin-left:8px;font-size:13px;"></span>
		</p>`;

		$('#tab-settings').html(html);
	}

	function dbOptRow(key, labelKey, count) {
		const hasItems = count === null || count > 0;
		const badge = count === null ? '' : ` <span class="vss-badge ${count > 0 ? 'vss-badge-warn' : 'vss-badge-pass'}">${esc(count)}</span>`;
		return `<div class="vss-toggle-row">
			<div>
				<strong>${esc(t(labelKey))}${badge}</strong>
			</div>
			<label class="vss-switch">
				<input type="checkbox" class="vss-db-opt-toggle" data-key="${esc(key)}" ${hasItems ? 'checked' : ''}>
				<span class="vss-slider"></span>
			</label>
		</div>`;
	}

	function renderDbOptimizeTab() {
		const s = currentDbStats || {};
		let html = `<div class="vss-section-title">${esc(t('db_opt_title'))}</div>`;
		html += `<p style="margin-bottom:14px;color:#555;">${esc(t('db_opt_desc'))}</p>`;
		html += `<p style="margin-bottom:16px;"><strong>${esc(t('db_total_size'))}:</strong> <code>${esc(s.total_size_mb || 0)} MB</code> &nbsp;|&nbsp; <strong>${esc(t('db_overhead'))}:</strong> <code>${esc(s.overhead_mb || 0)} MB</code> &nbsp;|&nbsp; <strong>${esc(t('db_tables'))}:</strong> <code>${esc(s.tables_count || 0)}</code></p>`;

		html += '<div class="vss-setting-group" style="max-width:680px;">';
		html += dbOptRow('revisions', 'opt_revisions', s.revisions || 0);
		html += dbOptRow('auto_drafts', 'opt_auto_drafts', s.auto_drafts || 0);
		html += dbOptRow('trashed_posts', 'opt_trashed_posts', s.trashed_posts || 0);
		html += dbOptRow('spam_trash_comments', 'opt_spam_comments', s.spam_trash_comments || 0);
		html += dbOptRow('expired_transients', 'opt_transients', s.expired_transients || 0);
		html += dbOptRow('orphaned_postmeta', 'opt_orphan_meta', s.orphaned_postmeta || 0);
		html += dbOptRow('optimize_tables', 'opt_tables', null);
		html += '</div>';

		html += `<p style="margin-top:16px;display:flex;gap:10px;align-items:center;">
			<button type="button" id="vss-run-db-optimize" class="vss-btn vss-btn-primary">${esc(t('btn_optimize_db'))}</button>
			<button type="button" id="vss-refresh-db-stats" class="vss-btn vss-btn-secondary">${esc(t('btn_refresh_stats'))}</button>
			<span id="vss-db-opt-status" style="margin-left:8px;font-size:13px;"></span>
		</p>`;

		$('#tab-db-optimize').html(html);
	}

	$(document).ready(function () {
		renderAll();

		$('.vss-tabs .vss-tab').on('click', function (e) {
			e.preventDefault();
			const target = $(this).data('tab');
			$('.vss-tabs .vss-tab').removeClass('is-active');
			$(this).addClass('is-active');
			$('.vss-tab-panel').removeClass('active');
			$('#' + target).addClass('active');
		});

		$('#vss-start-scan').on('click', runFullScan);

		$(document).on('click', '#vss-save-settings', async function () {
			const prevLang = currentSettings.ui_language || 'auto';
			const updated = {};
			$('.vss-setting-toggle').each(function () {
				updated[$(this).data('key')] = $(this).is(':checked');
			});
			updated.ui_language = $('#vss-ui-language').val() || 'auto';
			updated.alert_email = $('#vss-alert-email').val() || '';
			updated.owner_email = $('#vss-owner-email').val() || '';
			updated.login_captcha_provider = $('#vss-captcha-provider').val() || 'none';
			updated.login_captcha_site_key = $('#vss-captcha-site-key').val() || '';
			updated.login_captcha_secret_key = $('#vss-captcha-secret-key').val() || '';
			updated.antispam_action = $('#vss-antispam-action').val() || 'block';
			updated.antispam_max_links = parseInt($('#vss-antispam-max-links').val(), 10);
			updated.antispam_custom_keywords = $('#vss-antispam-custom-kw').val() || '';
			const $status = $('#vss-settings-status');
			$status.text(t('saving'));
			try {
				const res = await ajaxCall('vss_save_settings', { settings: JSON.stringify(updated) });
				currentSettings = res.data.settings || updated;
				$status.text(t('saved_ok')).css('color', '#007017');
				if (currentSettings.ui_language !== prevLang) {
					setTimeout(() => window.location.reload(), 400);
				}
			} catch (err) {
				$status.text(t('save_err')).css('color', '#b32d2e');
			}
		});

		$(document).on('click', '.vss-btn-inspect', async function () {
			const file = $(this).data('file');
			try {
				const res = await ajaxCall('vss_inspect_file', { file: file });
				$('#vss-modal-title').text(file + (res.data.truncated ? t('truncated_note') : ''));
				$('#vss-modal-code').text(res.data.content || t('empty_file'));
				$('#vss-modal').fadeIn(120);
			} catch (err) {
				alert(err.responseJSON && err.responseJSON.data ? err.responseJSON.data.message : t('read_err'));
			}
		});

		$(document).on('click', '.vss-btn-inspect-db', async function () {
			const table = $(this).data('table');
			const id = $(this).data('id');
			const title = $(this).data('title');
			try {
				const res = await ajaxCall('vss_inspect_db_row', { table: table, id: id, title: title });
				$('#vss-modal-title').text(table + ' #' + id + (title ? ' (' + title + ')' : '') + (res.data.truncated ? t('truncated_note') : ''));
				$('#vss-modal-code').text(res.data.content || t('empty_file'));
				$('#vss-modal').fadeIn(120);
			} catch (err) {
				alert(err.responseJSON && err.responseJSON.data ? err.responseJSON.data.message : t('read_err'));
			}
		});

		$(document).on('click', '.vss-btn-quarantine', async function () {
			const file = $(this).data('file');
			if (!confirm(t('confirm_quarantine', file))) return;
			try {
				const res = await ajaxCall('vss_quarantine_file', { file: file });
				quarantineList = res.data.quarantine || [];
				renderQuarantine();
				alert(t('quarantine_ok'));
			} catch (err) {
				alert(err.responseJSON && err.responseJSON.data ? err.responseJSON.data.message : t('quarantine_err'));
			}
		});

		$(document).on('click', '.vss-btn-restore', async function () {
			const id = $(this).data('id');
			if (!confirm(t('confirm_restore'))) return;
			try {
				const res = await ajaxCall('vss_restore_file', { id: id });
				quarantineList = res.data.quarantine || [];
				renderQuarantine();
			} catch (err) {
				alert(t('restore_err'));
			}
		});

		$(document).on('click', '.vss-btn-delete-q', async function () {
			const id = $(this).data('id');
			if (!confirm(t('confirm_delete'))) return;
			try {
				const res = await ajaxCall('vss_delete_quarantined', { id: id });
				quarantineList = res.data.quarantine || [];
				renderQuarantine();
			} catch (err) {
				alert(t('delete_err'));
			}
		});

		$(document).on('click', '.vss-btn-ignore', async function () {
			const file = $(this).data('file');
			if (!confirm(t('confirm_ignore', file))) return;
			try {
				const res = await ajaxCall('vss_ignore_file', { file: file });
				ignoredFiles = res.data.ignoredFiles || {};
				if (currentReport && currentReport.files && Array.isArray(currentReport.files.findings)) {
					currentReport.files.findings = currentReport.files.findings.filter(f => f.file !== file);
					renderAll();
				}
				renderQuarantine();
				alert(t('ignore_ok'));
			} catch (err) {
				alert(err.responseJSON && err.responseJSON.data ? err.responseJSON.data.message : t('ignore_err'));
			}
		});

		$(document).on('click', '.vss-btn-unignore', async function () {
			const file = $(this).data('file');
			try {
				const res = await ajaxCall('vss_unignore_file', { file: file });
				ignoredFiles = res.data.ignoredFiles || {};
				renderQuarantine();
			} catch (err) {
				alert(t('ignore_err'));
			}
		});

		$('.vss-modal-close, #vss-modal').on('click', function (e) {
			if (e.target === this) {
				$('#vss-modal').fadeOut(120);
			}
		});

		$(document).on('click', '#vss-capture-fim', async function () {
			const $status = $('#vss-settings-status');
			try {
				const res = await ajaxCall('vss_capture_fim');
				const count = res.data && res.data.files ? Object.keys(res.data.files).length : 0;
				$status.text(t('fim_captured_ok', count, res.data.captured_at || '')).css('color', '#007017');
			} catch (err) {
				$status.text(t('save_err')).css('color', '#b32d2e');
			}
		});

		$(document).on('click', '#vss-refresh-db-stats', async function () {
			try {
				const res = await ajaxCall('vss_get_db_stats');
				currentDbStats = res.data || {};
				renderDbOptimizeTab();
			} catch (err) {
				alert(t('optimize_err'));
			}
		});

		$(document).on('click', '#vss-run-db-optimize', async function () {
			const $btn = $(this).prop('disabled', true);
			const tasks = {};
			$('.vss-db-opt-toggle').each(function () {
				tasks[$(this).data('key')] = $(this).is(':checked');
			});
			$('#vss-db-opt-status').text(t('optimizing_db')).css('color', '#555');
			try {
				const res = await ajaxCall('vss_optimize_db', { tasks: JSON.stringify(tasks) });
				currentDbStats = res.data.stats || {};
				const r = res.data.results || {};
				renderDbOptimizeTab();
				$('#vss-db-opt-status').text(t('optimize_done', r.tables_optimized || 0)).css('color', '#007017');
			} catch (err) {
				$('#vss-db-opt-status').text(t('optimize_err')).css('color', '#b32d2e');
			} finally {
				$btn.prop('disabled', false);
			}
		});
	});
})(jQuery);
