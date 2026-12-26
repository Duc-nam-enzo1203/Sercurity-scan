<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class VSS_Admin {

	const OPTION_LAST_REPORT = 'vss_last_scan_report';

	public function __construct() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'in_admin_header', array( $this, 'suppress_notices_on_plugin_page' ), 999 );

		add_action( 'wp_ajax_vss_run_stage', array( $this, 'ajax_run_stage' ) );
		add_action( 'wp_ajax_vss_scan_files_batch', array( $this, 'ajax_scan_files_batch' ) );
		add_action( 'wp_ajax_vss_save_report', array( $this, 'ajax_save_report' ) );
		add_action( 'wp_ajax_vss_inspect_file', array( $this, 'ajax_inspect_file' ) );
		add_action( 'wp_ajax_vss_quarantine_file', array( $this, 'ajax_quarantine_file' ) );
		add_action( 'wp_ajax_vss_restore_file', array( $this, 'ajax_restore_file' ) );
		add_action( 'wp_ajax_vss_delete_quarantined', array( $this, 'ajax_delete_quarantined' ) );
		add_action( 'wp_ajax_vss_ignore_file', array( $this, 'ajax_ignore_file' ) );
		add_action( 'wp_ajax_vss_unignore_file', array( $this, 'ajax_unignore_file' ) );
		add_action( 'wp_ajax_vss_export_report', array( $this, 'ajax_export_report' ) );
		add_action( 'wp_ajax_vss_save_settings', array( $this, 'ajax_save_settings' ) );
		add_action( 'wp_ajax_vss_get_db_stats', array( $this, 'ajax_get_db_stats' ) );
		add_action( 'wp_ajax_vss_optimize_db', array( $this, 'ajax_optimize_db' ) );
		add_action( 'wp_ajax_vss_capture_fim', array( $this, 'ajax_capture_fim' ) );
		add_action( 'wp_ajax_vss_inspect_db_row', array( $this, 'ajax_inspect_db_row' ) );
	}

	public function register_menu() {
		add_menu_page(
			__( 'Site Security & Anomaly Scan', 'vss-security-scan' ),
			__( 'Security Scan', 'vss-security-scan' ),
			'manage_options',
			'vss-security-scan',
			array( $this, 'render_page' ),
			'dashicons-shield-alt',
			80
		);
	}

	/**
	 * Keep the Security Scan dashboard clean by suppressing third-party admin notices on its own page.
	 */
	public function suppress_notices_on_plugin_page() {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && $screen->id === 'toplevel_page_vss-security-scan' ) {
			remove_all_actions( 'admin_notices' );
			remove_all_actions( 'all_admin_notices' );
			remove_all_actions( 'user_admin_notices' );
			remove_all_actions( 'network_admin_notices' );
		}
	}

	public function enqueue_assets( $hook ) {
		if ( $hook !== 'toplevel_page_vss-security-scan' ) {
			return;
		}
		$css_ver = file_exists( VSS_PLUGIN_DIR . 'assets/admin.css' ) ? (string) filemtime( VSS_PLUGIN_DIR . 'assets/admin.css' ) : VSS_VERSION;
		$js_ver  = file_exists( VSS_PLUGIN_DIR . 'assets/admin.js' ) ? (string) filemtime( VSS_PLUGIN_DIR . 'assets/admin.js' ) : VSS_VERSION;
		wp_enqueue_style( 'vss-admin-css', VSS_PLUGIN_DIR ? VSS_PLUGIN_URL . 'assets/admin.css' : '', array(), $css_ver );
		wp_enqueue_script( 'vss-admin-js', VSS_PLUGIN_URL . 'assets/admin.js', array( 'jquery' ), $js_ver, true );

		$last_report = get_option( self::OPTION_LAST_REPORT, null );

		wp_localize_script(
			'vss-admin-js',
			'VSS_DATA',
			array(
				'ajaxUrl'     => admin_url( 'admin-ajax.php', 'relative' ),
				'nonce'       => wp_create_nonce( 'vss_scan_nonce' ),
				'lastReport'  => is_array( $last_report ) ? $last_report : null,
				'quarantine'  => VSS_Quarantine::get_all(),
				'ignoredFiles'=> VSS_File_Scanner::get_ignored_files(),
				'settings'    => VSS_Hardening::get_settings(),
				'dbStats'     => VSS_Forensics::get_db_optimize_stats(),
				'antispamBlocked' => VSS_AntiSpam::get_blocked_count(),
				'i18n'        => self::get_js_i18n(),
			)
		);
	}

	private static function get_js_i18n() {
		return array(
			'prep_files'           => __( 'Indexing all files on the system...', 'vss-security-scan' ),
			'scanning_files'       => __( 'Scanning malware & permissions: {0} / {1} files...', 'vss-security-scan' ),
			'scanning_core'        => __( 'Checking WordPress Core integrity (checksums), Drop-ins & MU-Plugins...', 'vss-security-scan' ),
			'scanning_forensics'   => __( 'Analyzing historical anomalies (Users, DB, Cron, Logs)...', 'vss-security-scan' ),
			'scanning_audit'       => __( 'Auditing site-wide security configuration...', 'vss-security-scan' ),
			'saving_report'        => __( 'Saving report...', 'vss-security-scan' ),
			'scan_done'            => __( 'Scan complete ({0} files) at {1}', 'vss-security-scan' ),
			'scan_error'           => __( 'An error occurred during the scan. Please check Console / PHP error log.', 'vss-security-scan' ),
			'no_data'              => __( 'No scan data yet. Click <strong>Run Full Scan</strong> to start.', 'vss-security-scan' ),
			'malware_sec_title'    => __( '1. Detected Malware & Locked Files ({0})', 'vss-security-scan' ),
			'no_malware'           => __( 'No malware or locked files detected.', 'vss-security-scan' ),
			'th_severity'          => __( 'Severity', 'vss-security-scan' ),
			'th_file'              => __( 'File', 'vss-security-scan' ),
			'th_details'           => __( 'Details', 'vss-security-scan' ),
			'th_perms_mtime'       => __( 'Perms / Modified', 'vss-security-scan' ),
			'th_actions'           => __( 'Actions', 'vss-security-scan' ),
			'line'                 => __( 'line', 'vss-security-scan' ),
			'inspect_code'         => __( 'Inspect', 'vss-security-scan' ),
			'quarantine'           => __( 'Quarantine', 'vss-security-scan' ),
			'ignore_file'          => __( 'Ignore', 'vss-security-scan' ),
			'unignore_file'        => __( 'Remove', 'vss-security-scan' ),
			'ignored_title'        => __( 'Whitelisted Files — SHA-256 Verified ({0})', 'vss-security-scan' ),
			'no_ignored'           => __( 'No whitelisted files.', 'vss-security-scan' ),
			'th_sha256'            => __( 'SHA-256 Hash', 'vss-security-scan' ),
			'th_ignored_at'        => __( 'Whitelisted At', 'vss-security-scan' ),
			'confirm_ignore'       => __( 'Whitelist "{0}" by its current SHA-256 hash? It will be flagged again automatically if modified.', 'vss-security-scan' ),
			'ignore_ok'            => __( 'File whitelisted (SHA-256 locked).', 'vss-security-scan' ),
			'ignore_err'           => __( 'Error updating whitelist.', 'vss-security-scan' ),
			'recent_sec_title'     => __( '2. PHP/JS/.htaccess Files Created or Modified in Last 30 Days ({0})', 'vss-security-scan' ),
			'no_recent'            => __( 'No script files changed in the last 30 days.', 'vss-security-scan' ),
			'th_age'               => __( 'Age (days)', 'vss-security-scan' ),
			'th_mtime'             => __( 'Modified (UTC)', 'vss-security-scan' ),
			'th_ctime'             => __( 'Created/Changed', 'vss-security-scan' ),
			'th_perms'             => __( 'Perms', 'vss-security-scan' ),
			'th_view'              => __( 'View', 'vss-security-scan' ),
			'wp_version_line'      => __( 'WordPress Version: <strong>{0}</strong> ({1}) — Checksum API: <strong>{2}</strong>', 'vss-security-scan' ),
			'mod_core_title'       => __( 'Modified Core Files ({0})', 'vss-security-scan' ),
			'no_mod_core'          => __( 'All WordPress Core files match official checksums.', 'vss-security-scan' ),
			'th_reason'            => __( 'Reason', 'vss-security-scan' ),
			'unk_core_title'       => __( 'Unknown Files in wp-admin / wp-includes ({0})', 'vss-security-scan' ),
			'no_unk_core'          => __( 'No unknown files found in wp-admin or wp-includes.', 'vss-security-scan' ),
			'th_size'              => __( 'Size', 'vss-security-scan' ),
			'dropins_mu_title'     => __( 'Drop-ins ({0}) & MU-Plugins ({1})', 'vss-security-scan' ),
			'no_dropins_mu'        => __( 'No Drop-ins or MU-Plugins found.', 'vss-security-scan' ),
			'th_type'              => __( 'Type', 'vss-security-scan' ),
			'folder'               => __( 'Directory', 'vss-security-scan' ),
			'users_sec_title'      => __( '1. Privileged Accounts & User Anomalies ({0})', 'vss-security-scan' ),
			'th_username'          => __( 'Username', 'vss-security-scan' ),
			'th_email'             => __( 'Email', 'vss-security-scan' ),
			'th_roles'             => __( 'Roles', 'vss-security-scan' ),
			'th_registered'        => __( 'Registered', 'vss-security-scan' ),
			'th_sessions'          => __( 'Sessions', 'vss-security-scan' ),
			'badge_new'            => __( 'New', 'vss-security-scan' ),
			'options_cron_title'   => __( '2. wp_options & WP-Cron Audit', 'vss-security-scan' ),
			'cron_summary'         => __( 'Total WP-Cron hooks: <strong>{0}</strong> | Unknown hooks to review: <strong>{1}</strong>', 'vss-security-scan' ),
			'th_cron_hook'         => __( 'Cron Hook', 'vss-security-scan' ),
			'th_next_run'          => __( 'Next Run (UTC)', 'vss-security-scan' ),
			'db_inj_title'         => __( '3. Database Injection Indicators ({0})', 'vss-security-scan' ),
			'no_db_inj'            => __( 'No suspicious &lt;script&gt;/&lt;iframe&gt;/eval() patterns found in posts/postmeta/comments.', 'vss-security-scan' ),
			'th_table'             => __( 'Table', 'vss-security-scan' ),
			'th_title'             => __( 'Title', 'vss-security-scan' ),
			'sgs_logs_title'       => __( '4. SiteGround Security Historical Logs', 'vss-security-scan' ),
			'sgs_summary'          => __( 'Total logged events: <strong>{0}</strong> (from <code>{1}</code> to <code>{2}</code>)', 'vss-security-scan' ),
			'th_time_utc'          => __( 'Time (UTC)', 'vss-security-scan' ),
			'th_desc'              => __( 'Description', 'vss-security-scan' ),
			'vss_logs_title'       => __( '5. Internal Security Activity Logs ({0})', 'vss-security-scan' ),
			'no_vss_logs'          => __( 'No internal activity logs recorded yet (or logging is disabled).', 'vss-security-scan' ),
			'disk_logs_title'      => __( '6. Disk Log Files', 'vss-security-scan' ),
			'audit_score_line'     => __( 'Overall Security Score: <strong>{0}/100</strong>', 'vss-security-scan' ),
			'th_status'            => __( 'Status', 'vss-security-scan' ),
			'th_check'             => __( 'Check', 'vss-security-scan' ),
			'th_current'           => __( 'Current', 'vss-security-scan' ),
			'th_recommendation'    => __( 'Recommendation', 'vss-security-scan' ),
			'quarantine_title'     => __( 'Quarantined Files ({0})', 'vss-security-scan' ),
			'no_quarantine'        => __( 'No files currently in quarantine.', 'vss-security-scan' ),
			'th_orig_path'         => __( 'Original Path', 'vss-security-scan' ),
			'th_orig_perms'        => __( 'Old Perms', 'vss-security-scan' ),
			'th_quarantined_at'    => __( 'Quarantined At', 'vss-security-scan' ),
			'restore'              => __( 'Restore', 'vss-security-scan' ),
			'delete_forever'       => __( 'Delete Permanently', 'vss-security-scan' ),
			'grp_hardening'        => __( 'Realtime Hardening (Flexible Toggles)', 'vss-security-scan' ),
			'grp_scan_scope'       => __( 'Scan Scope (Toggle Modules)', 'vss-security-scan' ),
			'grp_language'         => __( 'Plugin Language / Ngôn ngữ', 'vss-security-scan' ),
			'lang_label'           => __( 'Interface Language', 'vss-security-scan' ),
			'lang_desc'            => __( 'Choose the display language for this plugin (reload page after saving).', 'vss-security-scan' ),
			'lang_auto'            => __( 'Auto (Follow WordPress Site Language)', 'vss-security-scan' ),
			't_protect_self'       => __( 'Lock Security Scan Plugin (Prevent Deactivate/Delete)', 'vss-security-scan' ),
			'd_protect_self'       => __( 'Hide Deactivate/Delete links for non-owner accounts so clients cannot disable protection.', 'vss-security-scan' ),
			'owner_email_label'    => __( 'Owner Email (Allowed to Deactivate)', 'vss-security-scan' ),
			'owner_email_desc'     => __( 'Only this user email can deactivate/delete this plugin (leave blank to lock for all).', 'vss-security-scan' ),
			'captcha_prov_label'   => __( 'Login CAPTCHA Protection', 'vss-security-scan' ),
			'captcha_prov_desc'    => __( 'Require Cloudflare Turnstile or Google reCAPTCHA v2 on wp-login.php.', 'vss-security-scan' ),
			'captcha_none'         => __( 'Disabled', 'vss-security-scan' ),
			'captcha_site_key'     => __( 'CAPTCHA Site Key', 'vss-security-scan' ),
			'captcha_secret_key'   => __( 'CAPTCHA Secret Key', 'vss-security-scan' ),
			'grp_antispam'         => __( 'Anti-Spam Protection', 'vss-security-scan' ),
			'antispam_blocked_lbl' => __( 'Total spam blocked', 'vss-security-scan' ),
			't_antispam_comments'  => __( 'Enable Comment Anti-Spam Protection', 'vss-security-scan' ),
			'd_antispam_comments'  => __( 'Block bots using invisible honeypot, speed check, link limits, and spam keyword filtering.', 'vss-security-scan' ),
			'antispam_action_lbl'  => __( 'When Spam Is Detected', 'vss-security-scan' ),
			'antispam_action_desc' => __( 'Reject immediately (keeps DB clean) or move to WordPress Spam folder.', 'vss-security-scan' ),
			'antispam_act_block'   => __( 'Block Immediately (HTTP 403)', 'vss-security-scan' ),
			'antispam_act_spam'    => __( 'Mark as Spam', 'vss-security-scan' ),
			't_antispam_pingbacks' => __( 'Disable Pingbacks & Trackbacks', 'vss-security-scan' ),
			'd_antispam_pingbacks' => __( 'Block automated pingback/trackback spam.', 'vss-security-scan' ),
			't_antispam_url'       => __( 'Remove Website Field & Block Author URLs', 'vss-security-scan' ),
			'd_antispam_url'       => __( 'Hide the Website input on comment forms and block bots that submit an author URL.', 'vss-security-scan' ),
			't_antispam_rest'      => __( 'Block Unauthenticated REST API Comments', 'vss-security-scan' ),
			'd_antispam_rest'      => __( 'Prevent spam bots from posting directly to /wp-json/wp/v2/comments.', 'vss-security-scan' ),
			't_trust_proxy'        => __( 'Trust Cloudflare / Reverse-Proxy IP Headers', 'vss-security-scan' ),
			'd_trust_proxy'        => __( 'Use CF-Connecting-IP / X-Forwarded-For for rate limits and logs when behind Cloudflare or a proxy.', 'vss-security-scan' ),
			'antispam_links_lbl'   => __( 'Max Links Allowed in Comment', 'vss-security-scan' ),
			'antispam_links_desc'  => __( 'Comments exceeding this number of URLs are treated as spam.', 'vss-security-scan' ),
			'antispam_links_unlim' => __( 'Unlimited', 'vss-security-scan' ),
			't_antispam_rate'      => __( 'Comment Flood Rate Limit (3 / 5m)', 'vss-security-scan' ),
			'd_antispam_rate'      => __( 'Limit each IP address to 3 comments every 5 minutes.', 'vss-security-scan' ),
			't_antispam_kw'        => __( 'Block Gambling, Casino & Pharma Spam Keywords', 'vss-security-scan' ),
			'd_antispam_kw'        => __( 'Filter common casino/betting/crypto/pharma spam domains and keywords.', 'vss-security-scan' ),
			'antispam_custom_kw'   => __( 'Custom Blocked Keywords (one per line or comma-separated)', 'vss-security-scan' ),
			't_antispam_captcha'   => __( 'Require CAPTCHA on Comment Form', 'vss-security-scan' ),
			'd_antispam_captcha'   => __( 'Reuse the Turnstile / reCAPTCHA keys configured on the left for guest comments.', 'vss-security-scan' ),
			't_antispam_reg'       => __( 'Enable Registration Anti-Spam (Honeypot + CAPTCHA)', 'vss-security-scan' ),
			'd_antispam_reg'       => __( 'Protect wp-login.php?action=register from automated bot signups.', 'vss-security-scan' ),
			't_antispam_disable'   => __( 'Disable All Comments Site-Wide', 'vss-security-scan' ),
			'd_antispam_disable'   => __( 'Completely close comments, pingbacks, and comment endpoints across the entire site.', 'vss-security-scan' ),
			'd_block_file_edit'    => __( 'Immediately lock direct code editing in WP Admin.', 'vss-security-scan' ),
			't_block_plugin_mods'  => __( 'Lock Plugin & Theme Install/Update/Delete in Admin', 'vss-security-scan' ),
			'd_block_plugin_mods'  => __( 'Prevent clients or compromised admins from installing unknown plugins or modifying themes.', 'vss-security-scan' ),
			't_login_rate_limit'   => __( 'Login Brute-Force Protection (5 attempts / 15m)', 'vss-security-scan' ),
			'd_login_rate_limit'   => __( 'Temporarily lock out IP addresses after 5 consecutive failed login attempts.', 'vss-security-scan' ),
			't_scheduled_scan'     => __( 'Daily Automated Security Scan & Email Alert', 'vss-security-scan' ),
			'd_scheduled_scan'     => __( 'Automatically check FIM baseline, new admins, and DB injections daily via WP-Cron.', 'vss-security-scan' ),
			'alert_email_label'    => __( 'Alert Email Address', 'vss-security-scan' ),
			'alert_email_desc'     => __( 'Leave blank to use the WordPress Admin Email.', 'vss-security-scan' ),
			'btn_capture_fim'      => __( 'Save Clean File Baseline (FIM)', 'vss-security-scan' ),
			'fim_captured_ok'      => __( 'Clean baseline saved ({0} files) at {1}', 'vss-security-scan' ),
			'fim_title'            => __( 'Critical File Integrity Baseline (FIM)', 'vss-security-scan' ),
			'fim_no_baseline'      => __( 'No baseline saved yet. Click "Save Clean File Baseline (FIM)" in Hardening & Settings.', 'vss-security-scan' ),
			'fim_all_clean'        => __( 'All monitored critical files match clean baseline ({0}).', 'vss-security-scan' ),
			't_disable_xmlrpc'     => __( 'Disable XML-RPC (xmlrpc.php)', 'vss-security-scan' ),
			'd_disable_xmlrpc'     => __( 'Block brute-force and pingback DDoS via xmlrpc.php.', 'vss-security-scan' ),
			't_block_rest_users'   => __( 'Block REST API User Enumeration', 'vss-security-scan' ),
			'd_block_rest_users'   => __( 'Hide /wp-json/wp/v2/users from unauthenticated visitors.', 'vss-security-scan' ),
			't_block_author_enum'  => __( 'Block Author Enumeration (?author=N)', 'vss-security-scan' ),
			'd_block_author_enum'  => __( 'Redirect ?author=N queries to prevent leaking admin usernames.', 'vss-security-scan' ),
			't_protect_uploads'    => __( 'Block PHP Execution in wp-content/uploads/', 'vss-security-scan' ),
			'd_protect_uploads'    => __( 'Automatically add/remove PHP execution block in uploads/.htaccess.', 'vss-security-scan' ),
			't_hide_wp_headers'    => __( 'Hide WP Version & Add Security Headers', 'vss-security-scan' ),
			'd_hide_wp_headers'    => __( 'Remove generator meta tag and add X-Frame-Options, X-Content-Type-Options.', 'vss-security-scan' ),
			't_enable_act_log'     => __( 'Enable Internal Security Activity Log', 'vss-security-scan' ),
			'd_enable_act_log'     => __( 'Record logins, failed logins, user creation, role changes, and plugin/theme switches.', 'vss-security-scan' ),
			't_hide_updates'       => __( 'Hide Plugin, Theme & Core Update Notices', 'vss-security-scan' ),
			'd_hide_updates'       => __( 'Suppress update badges, update-core submenu, and WordPress update nags in WP Admin.', 'vss-security-scan' ),
			't_hide_admin_nags'    => __( 'Hide Miscellaneous Admin Notices & Upsells', 'vss-security-scan' ),
			'd_hide_admin_nags'    => __( 'Hide third-party plugin promo banners, review nags, and non-error admin notices.', 'vss-security-scan' ),
			't_scan_malware'       => __( 'Scan Malware & Locked Files', 'vss-security-scan' ),
			'd_scan_malware'       => __( 'Scan malware signatures, scripts in uploads/cache, and chmod 0000 files.', 'vss-security-scan' ),
			't_scan_core'          => __( 'Check WordPress Core Integrity', 'vss-security-scan' ),
			'd_scan_core'          => __( 'Verify MD5 checksums against api.wordpress.org, Drop-ins & MU-Plugins.', 'vss-security-scan' ),
			't_scan_forensics'     => __( 'Analyze Historical Anomalies', 'vss-security-scan' ),
			'd_scan_forensics'     => __( 'Audit Users, wp_options, WP-Cron, DB injections & Logs.', 'vss-security-scan' ),
			't_scan_audit'         => __( 'Run Security Posture Audit', 'vss-security-scan' ),
			'd_scan_audit'         => __( 'Compute overall security score and hardening recommendations.', 'vss-security-scan' ),
			't_reduce_fp'          => __( 'Reduce Core & Vendor False Positives', 'vss-security-scan' ),
			'd_reduce_fp'          => __( 'Skip benign hex/long-line heuristics in sodium_compat, ID3, SimplePie, polyfill.', 'vss-security-scan' ),
			'save_settings'        => __( 'Save Settings', 'vss-security-scan' ),
			'saving'               => __( 'Saving...', 'vss-security-scan' ),
			'saved_ok'             => __( 'Settings saved! Reloading if language changed...', 'vss-security-scan' ),
			'save_err'             => __( 'Error saving settings.', 'vss-security-scan' ),
			'truncated_note'       => __( ' (Showing first 64KB)', 'vss-security-scan' ),
			'empty_file'           => __( '(Empty file)', 'vss-security-scan' ),
			'read_err'             => __( 'Could not read file.', 'vss-security-scan' ),
			'confirm_quarantine'   => __( 'Move file "{0}" to Quarantine?', 'vss-security-scan' ),
			'quarantine_ok'        => __( 'File moved to quarantine.', 'vss-security-scan' ),
			'quarantine_err'       => __( 'Error quarantining file.', 'vss-security-scan' ),
			'confirm_restore'      => __( 'Restore this file to its original location?', 'vss-security-scan' ),
			'restore_err'          => __( 'Error restoring file.', 'vss-security-scan' ),
			'confirm_delete'       => __( 'Permanently delete this file from the server? This cannot be undone!', 'vss-security-scan' ),
			'delete_err'           => __( 'Error deleting file.', 'vss-security-scan' ),
			'db_opt_title'         => __( 'Database Cleanup & Optimization', 'vss-security-scan' ),
			'db_opt_desc'          => __( 'Remove unused revisions, auto-drafts, trashed items, expired transients, orphaned metadata, and optimize all database tables.', 'vss-security-scan' ),
			'db_total_size'        => __( 'Total DB Size', 'vss-security-scan' ),
			'db_overhead'          => __( 'Reclaimable Overhead', 'vss-security-scan' ),
			'db_tables'            => __( 'Total Tables', 'vss-security-scan' ),
			'opt_revisions'        => __( 'Post Revisions', 'vss-security-scan' ),
			'opt_auto_drafts'      => __( 'Auto-Drafts', 'vss-security-scan' ),
			'opt_trashed_posts'    => __( 'Trashed Posts', 'vss-security-scan' ),
			'opt_spam_comments'    => __( 'Spam & Trashed Comments', 'vss-security-scan' ),
			'opt_transients'       => __( 'Expired Transients', 'vss-security-scan' ),
			'opt_orphan_meta'      => __( 'Orphaned Postmeta', 'vss-security-scan' ),
			'opt_tables'           => __( 'Run OPTIMIZE TABLE on all tables', 'vss-security-scan' ),
			'btn_optimize_db'      => __( 'Optimize Database Now', 'vss-security-scan' ),
			'btn_refresh_stats'    => __( 'Refresh Stats', 'vss-security-scan' ),
			'optimizing_db'        => __( 'Optimizing database...', 'vss-security-scan' ),
			'optimize_done'        => __( 'Optimization complete! Optimized {0} tables.', 'vss-security-scan' ),
			'optimize_err'         => __( 'Error optimizing database.', 'vss-security-scan' ),
		);
	}

	private function verify_ajax_access() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => 'Bạn không có quyền thực hiện thao tác này.' ), 403 );
		}
		check_ajax_referer( 'vss_scan_nonce', 'nonce' );
	}

	public function ajax_run_stage() {
		$this->verify_ajax_access();
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 120 );
		}
		$stage = isset( $_POST['stage'] ) ? sanitize_key( wp_unslash( $_POST['stage'] ) ) : '';

		try {
			switch ( $stage ) {
				case 'prepare_files':
					wp_send_json_success( VSS_File_Scanner::prepare_file_list() );
					break;
				case 'core_integrity':
					wp_send_json_success( VSS_Core_Integrity::run() );
					break;
				case 'forensics':
					wp_send_json_success( VSS_Forensics::run() );
					break;
				case 'security_audit':
					wp_send_json_success( VSS_Security_Audit::run() );
					break;
				default:
					wp_send_json_error( array( 'message' => 'Stage không hợp lệ.' ), 400 );
			}
		} catch ( Throwable $e ) {
			wp_send_json_error(
				array(
					'message' => sprintf( '[%s] %s in %s:%d', $stage, $e->getMessage(), basename( $e->getFile() ), $e->getLine() ),
				),
				500
			);
		}
	}

	public function ajax_scan_files_batch() {
		$this->verify_ajax_access();
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 120 );
		}
		$offset = isset( $_POST['offset'] ) ? max( 0, (int) $_POST['offset'] ) : 0;
		$limit  = isset( $_POST['limit'] ) ? min( 500, max( 50, (int) $_POST['limit'] ) ) : 250;
		try {
			wp_send_json_success( VSS_File_Scanner::scan_batch( $offset, $limit ) );
		} catch ( Throwable $e ) {
			wp_send_json_error(
				array(
					'message' => sprintf( '[scan_batch:%d] %s in %s:%d', $offset, $e->getMessage(), basename( $e->getFile() ), $e->getLine() ),
				),
				500
			);
		}
	}

	public function ajax_save_report() {
		$this->verify_ajax_access();
		$raw = '';
		if ( isset( $_POST['report_b64'] ) ) {
			$b64 = (string) wp_unslash( $_POST['report_b64'] );
			if ( strlen( $b64 ) > 7000000 ) {
				wp_send_json_error( array( 'message' => 'Report payload exceeds maximum allowed size.' ), 400 );
			}
			$decoded_b64 = base64_decode( $b64, true );
			$raw         = is_string( $decoded_b64 ) ? $decoded_b64 : '';
		} elseif ( isset( $_POST['report'] ) ) {
			$raw = (string) wp_unslash( $_POST['report'] );
		}
		if ( strlen( $raw ) > 5242880 ) {
			wp_send_json_error( array( 'message' => 'Report payload exceeds maximum allowed size.' ), 400 );
		}
		$decoded = json_decode( $raw, true );
		if ( ! is_array( $decoded ) ) {
			wp_send_json_error( array( 'message' => 'Dữ liệu báo cáo không hợp lệ.' ), 400 );
		}
		$decoded['scanned_at'] = gmdate( 'Y-m-d H:i:s' ) . ' UTC';
		update_option( self::OPTION_LAST_REPORT, $decoded, false );
		wp_send_json_success( array( 'saved' => true, 'scanned_at' => $decoded['scanned_at'] ) );
	}

	public function ajax_inspect_file() {
		$this->verify_ajax_access();
		$file = isset( $_POST['file'] ) ? wp_unslash( $_POST['file'] ) : '';
		$res  = VSS_Quarantine::inspect_file( $file );
		if ( is_wp_error( $res ) ) {
			wp_send_json_error( array( 'message' => $res->get_error_message() ), 400 );
		}
		wp_send_json_success( $res );
	}

	public function ajax_quarantine_file() {
		$this->verify_ajax_access();
		$file = isset( $_POST['file'] ) ? wp_unslash( $_POST['file'] ) : '';
		$res  = VSS_Quarantine::quarantine_file( $file );
		if ( is_wp_error( $res ) ) {
			wp_send_json_error( array( 'message' => $res->get_error_message() ), 400 );
		}
		wp_send_json_success( array( 'item' => $res, 'quarantine' => VSS_Quarantine::get_all() ) );
	}

	public function ajax_restore_file() {
		$this->verify_ajax_access();
		$id  = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		$res = VSS_Quarantine::restore_file( $id );
		if ( is_wp_error( $res ) ) {
			wp_send_json_error( array( 'message' => $res->get_error_message() ), 400 );
		}
		wp_send_json_success( array( 'quarantine' => VSS_Quarantine::get_all() ) );
	}

	public function ajax_delete_quarantined() {
		$this->verify_ajax_access();
		$id  = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		$res = VSS_Quarantine::delete_quarantined( $id );
		if ( is_wp_error( $res ) ) {
			wp_send_json_error( array( 'message' => $res->get_error_message() ), 400 );
		}
		wp_send_json_success( array( 'quarantine' => VSS_Quarantine::get_all() ) );
	}

	public function ajax_ignore_file() {
		$this->verify_ajax_access();
		$file = isset( $_POST['file'] ) ? wp_unslash( $_POST['file'] ) : '';
		$res  = VSS_File_Scanner::ignore_file( $file );
		if ( is_wp_error( $res ) ) {
			wp_send_json_error( array( 'message' => $res->get_error_message() ), 400 );
		}
		wp_send_json_success( array( 'ignoredFiles' => $res ) );
	}

	public function ajax_unignore_file() {
		$this->verify_ajax_access();
		$file = isset( $_POST['file'] ) ? wp_unslash( $_POST['file'] ) : '';
		$res  = VSS_File_Scanner::unignore_file( $file );
		wp_send_json_success( array( 'ignoredFiles' => $res ) );
	}

	public function ajax_export_report() {
		$this->verify_ajax_access();
		$report = get_option( self::OPTION_LAST_REPORT, array() );
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="security-scan-report-' . gmdate( 'Ymd-His' ) . '.json"' );
		echo wp_json_encode( $report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
		exit;
	}

	public function ajax_save_settings() {
		$this->verify_ajax_access();
		$raw = isset( $_POST['settings'] ) ? wp_unslash( $_POST['settings'] ) : '';
		$decoded = json_decode( $raw, true );
		if ( ! is_array( $decoded ) ) {
			wp_send_json_error( array( 'message' => 'Dữ liệu cài đặt không hợp lệ.' ), 400 );
		}
		$saved = VSS_Hardening::save_settings( $decoded );
		wp_send_json_success( array( 'settings' => $saved ) );
	}

	public function ajax_get_db_stats() {
		$this->verify_ajax_access();
		wp_send_json_success( VSS_Forensics::get_db_optimize_stats() );
	}

	public function ajax_optimize_db() {
		$this->verify_ajax_access();
		$raw     = isset( $_POST['tasks'] ) ? wp_unslash( $_POST['tasks'] ) : '';
		$decoded = json_decode( $raw, true );
		if ( ! is_array( $decoded ) ) {
			wp_send_json_error( array( 'message' => 'Invalid optimization tasks.' ), 400 );
		}
		wp_send_json_success( VSS_Forensics::optimize_db( $decoded ) );
	}

	public function ajax_capture_fim() {
		$this->verify_ajax_access();
		wp_send_json_success( VSS_Core_Integrity::capture_fim_baseline() );
	}

	public function ajax_inspect_db_row() {
		$this->verify_ajax_access();
		$table = isset( $_POST['table'] ) ? sanitize_text_field( wp_unslash( $_POST['table'] ) ) : '';
		$id    = isset( $_POST['id'] ) ? (int) $_POST['id'] : 0;
		$title = isset( $_POST['title'] ) ? wp_unslash( $_POST['title'] ) : '';
		$res   = VSS_Forensics::inspect_db_row( $table, $id, $title );
		if ( is_wp_error( $res ) ) {
			wp_send_json_error( array( 'message' => $res->get_error_message() ), 400 );
		}
		wp_send_json_success( $res );
	}

	public function render_page() {
		?>
		<div class="wrap vss-wrap">
			<div class="vss-shell">
				<header class="vss-header">
					<div class="vss-header-title">
						<div class="vss-brand-row">
							<span class="vss-status-dot vss-dot-neutral" id="vss-global-dot"></span>
							<h1><?php esc_html_e( 'Site Security & Anomaly Scanner', 'vss-security-scan' ); ?></h1>
						</div>
						<p class="vss-subtitle"><?php esc_html_e( 'Malware signatures, SiteGround-locked files, Core checksums, historical forensics, and hardening controls.', 'vss-security-scan' ); ?></p>
					</div>
					<div class="vss-header-actions">
						<a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-ajax.php?action=vss_export_report', 'relative' ), 'vss_scan_nonce', 'nonce' ) ); ?>" id="vss-export-btn" class="vss-btn vss-btn-secondary" style="display:none;">
							<span class="dashicons dashicons-download"></span>
							<span><?php esc_html_e( 'Export JSON', 'vss-security-scan' ); ?></span>
						</a>
						<button type="button" id="vss-start-scan" class="vss-btn vss-btn-primary">
							<span class="dashicons dashicons-search"></span>
							<span><?php esc_html_e( 'Run Full Scan', 'vss-security-scan' ); ?></span>
						</button>
					</div>
				</header>

				<div id="vss-progress-box" class="vss-progress-panel" style="display:none;">
					<div class="vss-progress-meta">
						<span id="vss-progress-label"><?php esc_html_e( 'Preparing...', 'vss-security-scan' ); ?></span>
						<span id="vss-progress-pct" class="vss-mono">0%</span>
					</div>
					<div class="vss-progress-track">
						<div id="vss-progress-bar" class="vss-progress-bar" style="width:0%;"></div>
					</div>
				</div>

				<section class="vss-metrics-strip" id="vss-summary-grid">
					<div class="vss-metric vss-metric-score">
						<div class="vss-score-ring-wrap">
							<svg class="vss-score-ring" viewBox="0 0 44 44" width="44" height="44" aria-hidden="true">
								<circle class="vss-ring-bg" cx="22" cy="22" r="18" fill="none" stroke-width="4" />
								<circle class="vss-ring-fg" id="vss-score-arc" cx="22" cy="22" r="18" fill="none" stroke-width="4" stroke-dasharray="113.1" stroke-dashoffset="113.1" />
							</svg>
						</div>
						<div class="vss-metric-body">
							<div class="vss-metric-label"><?php esc_html_e( 'Security Score', 'vss-security-scan' ); ?></div>
							<div class="vss-metric-val vss-mono" id="vss-security-score">—</div>
						</div>
					</div>
					<div class="vss-metric">
						<div class="vss-metric-label">
							<span class="vss-status-dot vss-dot-danger"></span>
							<?php esc_html_e( 'Critical Threats', 'vss-security-scan' ); ?>
						</div>
						<div class="vss-metric-val vss-mono" id="vss-cnt-critical">—</div>
					</div>
					<div class="vss-metric">
						<div class="vss-metric-label">
							<span class="vss-status-dot vss-dot-warn"></span>
							<?php esc_html_e( 'Locked Files (SiteGround)', 'vss-security-scan' ); ?>
						</div>
						<div class="vss-metric-val vss-mono" id="vss-cnt-locked">—</div>
					</div>
					<div class="vss-metric">
						<div class="vss-metric-label">
							<span class="vss-status-dot vss-dot-muted"></span>
							<?php esc_html_e( 'Warnings / Core / DB', 'vss-security-scan' ); ?>
						</div>
						<div class="vss-metric-val vss-mono" id="vss-cnt-warnings">—</div>
					</div>
				</section>

				<nav class="vss-tabs" role="tablist">
					<a href="#tab-malware" class="vss-tab is-active" data-tab="tab-malware"><?php esc_html_e( 'Malware & File Anomalies', 'vss-security-scan' ); ?></a>
					<a href="#tab-core" class="vss-tab" data-tab="tab-core"><?php esc_html_e( 'Core Integrity & Drop-ins', 'vss-security-scan' ); ?></a>
					<a href="#tab-forensics" class="vss-tab" data-tab="tab-forensics"><?php esc_html_e( 'Historical Anomalies', 'vss-security-scan' ); ?></a>
					<a href="#tab-audit" class="vss-tab" data-tab="tab-audit"><?php esc_html_e( 'Security Audit', 'vss-security-scan' ); ?></a>
					<a href="#tab-db-optimize" class="vss-tab" data-tab="tab-db-optimize"><?php esc_html_e( 'Database & Optimize', 'vss-security-scan' ); ?></a>
					<a href="#tab-quarantine" class="vss-tab" data-tab="tab-quarantine"><?php esc_html_e( 'Quarantine', 'vss-security-scan' ); ?></a>
					<a href="#tab-settings" class="vss-tab" data-tab="tab-settings"><?php esc_html_e( 'Hardening & Settings', 'vss-security-scan' ); ?></a>
				</nav>

				<div class="vss-panels">
					<div id="tab-malware" class="vss-tab-panel active"></div>
					<div id="tab-core" class="vss-tab-panel"></div>
					<div id="tab-forensics" class="vss-tab-panel"></div>
					<div id="tab-audit" class="vss-tab-panel"></div>
					<div id="tab-db-optimize" class="vss-tab-panel"></div>
					<div id="tab-quarantine" class="vss-tab-panel"></div>
					<div id="tab-settings" class="vss-tab-panel"></div>
				</div>
			</div>

			<!-- Modal Inspect Code -->
			<div id="vss-modal" class="vss-modal" style="display:none;">
				<div class="vss-modal-content">
					<div class="vss-modal-header">
						<span id="vss-modal-title" class="vss-mono"><?php esc_html_e( 'Inspect File', 'vss-security-scan' ); ?></span>
						<button type="button" class="vss-modal-close" aria-label="Close">&times;</button>
					</div>
					<pre id="vss-modal-code" class="vss-code-view"></pre>
				</div>
			</div>
		</div>
		<?php
	}
}
