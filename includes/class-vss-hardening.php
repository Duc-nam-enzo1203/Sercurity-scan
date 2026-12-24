<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class VSS_Hardening {

	const OPTION_SETTINGS      = 'vss_settings';
	const OPTION_ACTIVITY_LOGS = 'vss_activity_logs';
	const MAX_LOG_ENTRIES      = 300;

	/**
	 * Default flexible settings.
	 *
	 * @return array
	 */
	public static function get_defaults() {
		return array(
			// Runtime Hardening Toggles
			'block_file_edit'         => false,
			'block_plugin_mods'       => false,
			'disable_xmlrpc'          => false,
			'block_rest_users'        => false,
			'block_author_enum'       => false,
			'protect_uploads_htaccess'=> false,
			'hide_wp_version_headers' => false,
			'login_rate_limit'        => false,
			'enable_activity_log'     => true,
			'hide_update_notices'     => false,
			'hide_admin_nags'         => false,
			'enable_scheduled_scan'   => false,
			'alert_email'             => '',
			'protect_self_plugin'     => false,
			'owner_email'             => '',
			'login_captcha_provider'  => 'none',
			'login_captcha_site_key'  => '',
			'login_captcha_secret_key'=> '',
			'trust_proxy_headers'     => false,

			// Anti-Spam Toggles
			'antispam_comments'           => false,
			'antispam_action'             => 'block',
			'antispam_disable_pingbacks'  => true,
			'antispam_remove_comment_url' => true,
			'antispam_block_rest_comments'=> true,
			'antispam_max_links'          => 1,
			'antispam_rate_limit'         => true,
			'antispam_block_keywords'     => true,
			'antispam_custom_keywords'    => '',
			'antispam_comment_captcha'    => false,
			'antispam_registration'       => false,
			'antispam_disable_comments'   => false,

			// Scan Scope Toggles
			'scan_malware'            => true,
			'scan_core'               => true,
			'scan_forensics'          => true,
			'scan_audit'              => true,
			'reduce_false_positives'  => true,

			// UI Language ('auto', 'en_US', 'vi')
			'ui_language'             => 'auto',
		);
	}

	/**
	 * Get merged settings.
	 *
	 * @return array
	 */
	public static function get_settings() {
		$saved = get_option( self::OPTION_SETTINGS, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		return wp_parse_args( $saved, self::get_defaults() );
	}

	/**
	 * Save settings and sync filesystem rules (e.g., uploads/.htaccess).
	 *
	 * @param array $input Raw settings array.
	 * @return array Saved settings.
	 */
	public static function save_settings( $input ) {
		$defaults = self::get_defaults();
		$clean    = array();

		foreach ( $defaults as $key => $default_val ) {
			if ( $key === 'ui_language' ) {
				$lang = isset( $input['ui_language'] ) ? sanitize_text_field( $input['ui_language'] ) : 'auto';
				$clean['ui_language'] = in_array( $lang, array( 'auto', 'en_US', 'vi' ), true ) ? $lang : 'auto';
			} elseif ( $key === 'alert_email' || $key === 'owner_email' ) {
				$clean[ $key ] = isset( $input[ $key ] ) ? sanitize_email( $input[ $key ] ) : '';
			} elseif ( $key === 'login_captcha_provider' ) {
				$prov = isset( $input[ $key ] ) ? sanitize_key( $input[ $key ] ) : 'none';
				$clean[ $key ] = in_array( $prov, array( 'none', 'turnstile', 'recaptcha' ), true ) ? $prov : 'none';
			} elseif ( $key === 'login_captcha_site_key' || $key === 'login_captcha_secret_key' ) {
				$clean[ $key ] = isset( $input[ $key ] ) ? sanitize_text_field( trim( (string) $input[ $key ] ) ) : '';
			} elseif ( $key === 'antispam_action' ) {
				$act = isset( $input[ $key ] ) ? sanitize_key( $input[ $key ] ) : 'block';
				$clean[ $key ] = in_array( $act, array( 'block', 'spam' ), true ) ? $act : 'block';
			} elseif ( $key === 'antispam_max_links' ) {
				$max = isset( $input[ $key ] ) ? (int) $input[ $key ] : 1;
				$clean[ $key ] = in_array( $max, array( -1, 0, 1, 2, 3 ), true ) ? $max : 1;
			} elseif ( $key === 'antispam_custom_keywords' ) {
				$clean[ $key ] = isset( $input[ $key ] ) ? sanitize_textarea_field( (string) $input[ $key ] ) : '';
			} else {
				$clean[ $key ] = ! empty( $input[ $key ] );
			}
		}

		update_option( self::OPTION_SETTINGS, $clean, false );
		self::sync_uploads_htaccess( $clean['protect_uploads_htaccess'] );
		self::sync_scheduled_scan( $clean['enable_scheduled_scan'] );

		return $clean;
	}

	/**
	 * Initialize active runtime protections & activity logging.
	 */
	public static function init() {
		$s = self::get_settings();

		// 1. Block Theme/Plugin file editing in WP Admin.
		if ( ! empty( $s['block_file_edit'] ) ) {
			add_filter( 'map_meta_cap', array( __CLASS__, 'filter_block_file_edit' ), 10, 2 );
		}

		// 1b. Block Plugin/Theme install, update & delete in WP Admin.
		if ( ! empty( $s['block_plugin_mods'] ) ) {
			add_filter( 'map_meta_cap', array( __CLASS__, 'filter_block_plugin_mods' ), 10, 2 );
		}

		// 2. Disable XML-RPC.
		if ( ! empty( $s['disable_xmlrpc'] ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'wp_headers', array( __CLASS__, 'remove_x_pingback_header' ) );
			add_action( 'init', array( __CLASS__, 'block_xmlrpc_request' ), 1 );
		}

		// 3. Block REST API user enumeration for unauthenticated visitors.
		if ( ! empty( $s['block_rest_users'] ) ) {
			add_filter( 'rest_endpoints', array( __CLASS__, 'filter_rest_users_endpoints' ) );
		}

		// 4. Block ?author=N user enumeration on frontend.
		if ( ! empty( $s['block_author_enum'] ) ) {
			add_action( 'template_redirect', array( __CLASS__, 'block_author_enumeration' ) );
		}

		// 5. Hide WP version & add basic security headers.
		if ( ! empty( $s['hide_wp_version_headers'] ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_action( 'send_headers', array( __CLASS__, 'send_security_headers' ) );
		}

		// 6. Hide WordPress Core, Plugin & Theme update notices/checks.
		if ( ! empty( $s['hide_update_notices'] ) ) {
			add_filter( 'pre_site_transient_update_core', array( __CLASS__, 'suppress_update_transient' ) );
			add_filter( 'pre_site_transient_update_plugins', array( __CLASS__, 'suppress_update_transient' ) );
			add_filter( 'pre_site_transient_update_themes', array( __CLASS__, 'suppress_update_transient' ) );
			add_action( 'admin_init', array( __CLASS__, 'remove_update_nags' ) );
			add_action( 'admin_menu', array( __CLASS__, 'remove_update_submenu' ), 999 );
		}

		// 7. Hide miscellaneous plugin promo/upsell notices in WP Admin.
		if ( ! empty( $s['hide_admin_nags'] ) ) {
			add_action( 'admin_head', array( __CLASS__, 'print_hide_admin_nags_css' ) );
		}

		// 7b. Login Brute-Force Protection.
		if ( ! empty( $s['login_rate_limit'] ) ) {
			add_filter( 'authenticate', array( __CLASS__, 'check_login_rate_limit' ), 30, 3 );
			add_action( 'wp_login_failed', array( __CLASS__, 'track_login_failure' ), 10, 1 );
			add_action( 'wp_login', array( __CLASS__, 'clear_login_failures' ), 10, 2 );
		}

		// 7c. Daily Scheduled Security Scan + Email Alert.
		add_action( 'vss_daily_security_scan', array( __CLASS__, 'run_scheduled_scan' ) );

		// 7d. Protect Security Scan plugin from being deactivated/deleted by non-owners.
		if ( ! empty( $s['protect_self_plugin'] ) ) {
			$self_base = defined( 'VSS_PLUGIN_FILE' ) ? plugin_basename( VSS_PLUGIN_FILE ) : 'Sercurity-scan-main/security-scan.php';
			add_filter( 'plugin_action_links_' . $self_base, array( __CLASS__, 'filter_self_plugin_actions' ), 999, 4 );
			add_filter( 'map_meta_cap', array( __CLASS__, 'filter_self_plugin_caps' ), 999, 4 );
			add_action( 'admin_init', array( __CLASS__, 'block_self_plugin_bulk_action' ), 1 );
		}

		// 7e. Cloudflare Turnstile / Google reCAPTCHA on WP Login.
		if ( ! empty( $s['login_captcha_provider'] ) && $s['login_captcha_provider'] !== 'none' && ! empty( $s['login_captcha_site_key'] ) && ! empty( $s['login_captcha_secret_key'] ) ) {
			add_action( 'login_enqueue_scripts', array( __CLASS__, 'enqueue_login_captcha' ) );
			add_action( 'login_form', array( __CLASS__, 'render_login_captcha' ) );
			add_filter( 'authenticate', array( __CLASS__, 'verify_login_captcha' ), 25, 3 );
		}

		// 8. Lightweight internal activity logger.
		if ( ! empty( $s['enable_activity_log'] ) ) {
			add_action( 'wp_login', array( __CLASS__, 'log_wp_login' ), 10, 2 );
			add_action( 'wp_login_failed', array( __CLASS__, 'log_wp_login_failed' ), 10, 1 );
			add_action( 'user_register', array( __CLASS__, 'log_user_register' ), 10, 1 );
			add_action( 'set_user_role', array( __CLASS__, 'log_role_change' ), 10, 3 );
			add_action( 'activated_plugin', array( __CLASS__, 'log_activated_plugin' ), 10, 1 );
			add_action( 'deactivated_plugin', array( __CLASS__, 'log_deactivated_plugin' ), 10, 1 );
			add_action( 'switch_theme', array( __CLASS__, 'log_switch_theme' ), 10, 1 );
		}
	}

	public static function filter_block_file_edit( $caps, $cap ) {
		if ( in_array( $cap, array( 'edit_themes', 'edit_plugins', 'edit_files' ), true ) ) {
			$caps[] = 'do_not_allow';
		}
		return $caps;
	}

	public static function filter_block_plugin_mods( $caps, $cap ) {
		if ( in_array( $cap, array( 'install_plugins', 'delete_plugins', 'update_plugins', 'install_themes', 'delete_themes', 'update_themes' ), true ) ) {
			$caps[] = 'do_not_allow';
		}
		return $caps;
	}

	/**
	 * Resolve client IP address, optionally trusting Cloudflare / reverse-proxy headers.
	 *
	 * @return string
	 */
	public static function get_client_ip() {
		$s = self::get_settings();
		if ( ! empty( $s['trust_proxy_headers'] ) ) {
			if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) {
				$cf_ip = trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) );
				if ( filter_var( $cf_ip, FILTER_VALIDATE_IP ) ) {
					return $cf_ip;
				}
			}
			if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
				$parts = explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) );
				$first = trim( $parts[0] );
				if ( filter_var( $first, FILTER_VALIDATE_IP ) ) {
					return $first;
				}
			}
		}

		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : '';
		return $ip !== '' ? $ip : 'unknown';
	}

	private static function get_client_ip_key() {
		return 'vss_lf_' . md5( self::get_client_ip() );
	}

	public static function check_login_rate_limit( $user, $username, $password ) {
		if ( empty( $username ) && empty( $password ) ) {
			return $user;
		}
		$fails = (int) get_transient( self::get_client_ip_key() );
		if ( $fails >= 5 ) {
			return new WP_Error(
				'vss_locked_out',
				__( 'Too many failed login attempts. Please try again in 15 minutes.', 'vss-security-scan' )
			);
		}
		return $user;
	}

	public static function track_login_failure( $username ) {
		$key   = self::get_client_ip_key();
		$fails = (int) get_transient( $key ) + 1;
		set_transient( $key, $fails, 15 * MINUTE_IN_SECONDS );
		if ( $fails === 5 ) {
			self::record_event( 'login_lockout', 'IP locked for 15m after 5 failed attempts (last user: ' . sanitize_user( $username ) . ')' );
		}
	}

	public static function clear_login_failures( $user_login, $user ) {
		delete_transient( self::get_client_ip_key() );
	}

	public static function sync_scheduled_scan( $enable ) {
		$hook = 'vss_daily_security_scan';
		if ( $enable ) {
			if ( ! wp_next_scheduled( $hook ) ) {
				wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', $hook );
			}
		} else {
			wp_clear_scheduled_hook( $hook );
		}
	}

	public static function run_scheduled_scan() {
		$alerts = array();

		if ( class_exists( 'VSS_Core_Integrity' ) ) {
			$fim = VSS_Core_Integrity::check_fim_baseline();
			if ( ! empty( $fim['changes'] ) ) {
				foreach ( $fim['changes'] as $ch ) {
					$alerts[] = sprintf( '[FIM %s] %s — %s', strtoupper( $ch['status'] ), $ch['file'], $ch['details'] );
				}
			}
		}

		if ( class_exists( 'VSS_Forensics' ) ) {
			$forensics = VSS_Forensics::run();
			if ( ! empty( $forensics['users']['anomalies'] ) ) {
				foreach ( $forensics['users']['anomalies'] as $ua ) {
					$alerts[] = '[USER] ' . $ua;
				}
			}
			if ( ! empty( $forensics['db_injections'] ) ) {
				foreach ( $forensics['db_injections'] as $db ) {
					$alerts[] = sprintf( '[DB %s] #%d (%s) — %s', $db['table'], $db['id'], $db['title'], $db['reason'] );
				}
			}
		}

		if ( ! empty( $alerts ) ) {
			$s     = self::get_settings();
			$to    = ! empty( $s['alert_email'] ) ? $s['alert_email'] : get_option( 'admin_email' );
			$subj  = sprintf( '[Security Alert] %s — %d issue(s) detected', wp_parse_url( home_url(), PHP_URL_HOST ), count( $alerts ) );
			$body  = "Automated Daily Security Scan detected potential issues:\n\n" . implode( "\n", $alerts ) . "\n\nLog in to WP Admin -> Security Scan to inspect.";
			if ( is_email( $to ) ) {
				wp_mail( $to, $subj, $body );
			}
			self::record_event( 'scheduled_alert', count( $alerts ) . ' issue(s) detected and emailed to ' . $to );
		}
	}

	private static function is_plugin_owner() {
		$s     = self::get_settings();
		$owner = trim( (string) ( $s['owner_email'] ?? '' ) );
		if ( $owner === '' ) {
			return false;
		}
		$user = wp_get_current_user();
		return $user && ! empty( $user->user_email ) && strcasecmp( $user->user_email, $owner ) === 0;
	}

	public static function filter_self_plugin_actions( $actions, $plugin_file, $plugin_data, $context ) {
		if ( ! self::is_plugin_owner() ) {
			unset( $actions['deactivate'], $actions['delete'] );
			$actions['vss_locked'] = '<span style="color:#64748b;">' . esc_html__( 'Protected by Security Scan', 'vss-security-scan' ) . '</span>';
		}
		return $actions;
	}

	public static function filter_self_plugin_caps( $caps, $cap, $user_id, $args ) {
		if ( in_array( $cap, array( 'deactivate_plugin', 'delete_plugins' ), true ) && ! self::is_plugin_owner() ) {
			$self_base = defined( 'VSS_PLUGIN_FILE' ) ? plugin_basename( VSS_PLUGIN_FILE ) : 'Sercurity-scan-main/security-scan.php';
			if ( isset( $args[0] ) && $args[0] === $self_base ) {
				$caps[] = 'do_not_allow';
			}
		}
		return $caps;
	}

	public static function block_self_plugin_bulk_action() {
		if ( self::is_plugin_owner() ) {
			return;
		}
		$self_base = defined( 'VSS_PLUGIN_FILE' ) ? plugin_basename( VSS_PLUGIN_FILE ) : 'Sercurity-scan-main/security-scan.php';
		$action    = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
		$action2   = isset( $_REQUEST['action2'] ) ? sanitize_key( wp_unslash( $_REQUEST['action2'] ) ) : '';
		$checked   = isset( $_REQUEST['checked'] ) && is_array( $_REQUEST['checked'] ) ? array_map( 'sanitize_text_field', wp_unslash( $_REQUEST['checked'] ) ) : array();
		$single    = isset( $_REQUEST['plugin'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['plugin'] ) ) : '';

		$is_deactivate_or_del = in_array( $action, array( 'deactivate', 'deactivate-selected', 'delete-selected' ), true )
			|| in_array( $action2, array( 'deactivate-selected', 'delete-selected' ), true );

		if ( $is_deactivate_or_del && ( $single === $self_base || in_array( $self_base, $checked, true ) ) ) {
			wp_die( esc_html__( 'This security plugin is protected and cannot be deactivated or deleted by your account.', 'vss-security-scan' ), 403 );
		}
	}

	public static function enqueue_login_captcha() {
		$s = self::get_settings();
		if ( $s['login_captcha_provider'] === 'turnstile' ) {
			wp_enqueue_script( 'vss-turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', array(), null, true );
		} elseif ( $s['login_captcha_provider'] === 'recaptcha' ) {
			wp_enqueue_script( 'vss-recaptcha', 'https://www.google.com/recaptcha/api.js', array(), null, true );
		}
	}

	public static function render_login_captcha() {
		$s = self::get_settings();
		if ( $s['login_captcha_provider'] === 'turnstile' ) {
			echo '<div class="cf-turnstile" style="margin:0 0 14px;" data-sitekey="' . esc_attr( $s['login_captcha_site_key'] ) . '"></div>';
		} elseif ( $s['login_captcha_provider'] === 'recaptcha' ) {
			echo '<div class="g-recaptcha" style="margin:0 0 14px;" data-sitekey="' . esc_attr( $s['login_captcha_site_key'] ) . '"></div>';
		}
	}

	public static function verify_login_captcha( $user, $username, $password ) {
		if ( empty( $username ) && empty( $password ) ) {
			return $user;
		}
		if ( is_wp_error( $user ) ) {
			return $user;
		}

		$s        = self::get_settings();
		$provider = $s['login_captcha_provider'] ?? 'none';
		$secret   = $s['login_captcha_secret_key'] ?? '';

		if ( $provider === 'turnstile' ) {
			$token = isset( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';
			$url   = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
		} elseif ( $provider === 'recaptcha' ) {
			$token = isset( $_POST['g-recaptcha-response'] ) ? sanitize_text_field( wp_unslash( $_POST['g-recaptcha-response'] ) ) : '';
			$url   = 'https://www.google.com/recaptcha/api/siteverify';
		} else {
			return $user;
		}

		if ( $token === '' ) {
			return new WP_Error( 'vss_captcha_missing', __( 'Please complete the security verification (CAPTCHA).', 'vss-security-scan' ) );
		}

		$ip  = self::get_client_ip();
		$res = wp_remote_post(
			$url,
			array(
				'timeout' => 10,
				'body'    => array(
					'secret'   => $secret,
					'response' => $token,
					'remoteip' => $ip,
				),
			)
		);

		if ( is_wp_error( $res ) ) {
			return new WP_Error( 'vss_captcha_error', __( 'Could not verify CAPTCHA with provider. Please try again.', 'vss-security-scan' ) );
		}

		$body = json_decode( wp_remote_retrieve_body( $res ), true );
		if ( empty( $body['success'] ) ) {
			return new WP_Error( 'vss_captcha_failed', __( 'CAPTCHA verification failed. Please try again.', 'vss-security-scan' ) );
		}

		return $user;
	}

	public static function remove_x_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	public static function block_xmlrpc_request() {
		if ( isset( $_SERVER['SCRIPT_FILENAME'] ) && basename( sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) ) ) === 'xmlrpc.php' ) {
			status_header( 403 );
			exit( 'XML-RPC is disabled by Site Security Scanner.' );
		}
	}

	public static function suppress_update_transient() {
		global $wp_version;
		return (object) array(
			'last_checked'    => time(),
			'version_checked' => $wp_version,
			'updates'         => array(),
		);
	}

	public static function remove_update_nags() {
		remove_action( 'admin_notices', 'update_nag', 3 );
		remove_action( 'network_admin_notices', 'update_nag', 3 );
		remove_action( 'admin_notices', 'maintenance_nag', 10 );
		remove_action( 'network_admin_notices', 'maintenance_nag', 10 );
	}

	public static function remove_update_submenu() {
		remove_submenu_page( 'index.php', 'update-core.php' );
	}

	public static function print_hide_admin_nags_css() {
		echo '<style id="vss-hide-admin-nags">
			.update-nag,
			.notice:not(.notice-error):not(.settings-error):not(.vss-notice),
			div.updated:not(.settings-error),
			.wp-mail-smtp-notice,
			.wpcode-admin-notice,
			.acf-admin-notice,
			.sg-notice,
			.update-plugins,
			#wp-admin-bar-updates {
				display: none !important;
			}
		</style>';
	}

	public static function filter_rest_users_endpoints( $endpoints ) {
		if ( ! is_user_logged_in() ) {
			unset( $endpoints['/wp/v2/users'] );
			unset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
		}
		return $endpoints;
	}

	public static function block_author_enumeration() {
		if ( ! is_admin() && isset( $_GET['author'] ) && is_numeric( $_GET['author'] ) ) {
			wp_safe_redirect( home_url( '/' ), 302 );
			exit;
		}
	}

	public static function send_security_headers() {
		if ( headers_sent() ) {
			return;
		}
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
	}

	/**
	 * Add or remove PHP execution block in wp-content/uploads/.htaccess.
	 *
	 * @param bool $enable Whether to enable protection.
	 */
	public static function sync_uploads_htaccess( $enable ) {
		$uploads = wp_upload_dir();
		if ( empty( $uploads['basedir'] ) ) {
			return;
		}
		$htaccess = trailingslashit( $uploads['basedir'] ) . '.htaccess';
		$marker_start = '# BEGIN VSS UPLOADS PROTECTION';
		$marker_end   = '# END VSS UPLOADS PROTECTION';

		$existing = file_exists( $htaccess ) && is_readable( $htaccess ) ? (string) @file_get_contents( $htaccess ) : '';
		$pattern  = '/' . preg_quote( $marker_start, '/' ) . '.*?' . preg_quote( $marker_end, '/' ) . '\r?\n?/s';
		$cleaned  = trim( (string) preg_replace( $pattern, '', $existing ) );

		if ( $enable ) {
			$rule = $marker_start . "\n"
				. "<FilesMatch \"\\.(?:php|phtml|php\\d|phar|cgi|pl|py|sh)$\">\n"
				. "  Order allow,deny\n"
				. "  Deny from all\n"
				. "  <IfModule mod_authz_core.c>\n"
				. "    Require all denied\n"
				. "  </IfModule>\n"
				. "</FilesMatch>\n"
				. $marker_end . "\n";
			$new_content = $cleaned !== '' ? ( $cleaned . "\n\n" . $rule ) : $rule;
			@file_put_contents( $htaccess, $new_content );
		} elseif ( file_exists( $htaccess ) ) {
			@file_put_contents( $htaccess, $cleaned !== '' ? $cleaned . "\n" : '' );
		}
	}

	/**
	 * Append an entry to the internal activity log.
	 */
	public static function record_event( $type, $detail ) {
		$logs = get_option( self::OPTION_ACTIVITY_LOGS, array() );
		if ( ! is_array( $logs ) ) {
			$logs = array();
		}
		$ip = self::get_client_ip();

		array_unshift(
			$logs,
			array(
				'time'   => gmdate( 'Y-m-d H:i:s' ),
				'type'   => sanitize_key( $type ),
				'ip'     => $ip,
				'detail' => sanitize_text_field( $detail ),
			)
		);

		if ( count( $logs ) > self::MAX_LOG_ENTRIES ) {
			$logs = array_slice( $logs, 0, self::MAX_LOG_ENTRIES );
		}
		update_option( self::OPTION_ACTIVITY_LOGS, $logs, false );
	}

	public static function get_activity_logs() {
		$logs = get_option( self::OPTION_ACTIVITY_LOGS, array() );
		return is_array( $logs ) ? $logs : array();
	}

	public static function log_wp_login( $user_login, $user ) {
		$roles = is_object( $user ) && is_array( $user->roles ) ? implode( ',', $user->roles ) : '';
		self::record_event( 'login_success', sprintf( __( 'User "%1$s" (%2$s) logged in successfully', 'vss-security-scan' ), $user_login, $roles ) );
	}

	public static function log_wp_login_failed( $username ) {
		self::record_event( 'login_failed', sprintf( __( 'Failed login attempt for username "%s"', 'vss-security-scan' ), $username ) );
	}

	public static function log_user_register( $user_id ) {
		$user = get_userdata( $user_id );
		$name = $user ? $user->user_login : '#' . $user_id;
		self::record_event( 'user_created', sprintf( __( 'New user account created: "%s"', 'vss-security-scan' ), $name ) );
	}

	public static function log_role_change( $user_id, $role, $old_roles ) {
		$user = get_userdata( $user_id );
		$name = $user ? $user->user_login : '#' . $user_id;
		self::record_event( 'role_changed', sprintf( __( 'User "%1$s" role changed from [%2$s] to [%3$s]', 'vss-security-scan' ), $name, implode( ',', (array) $old_roles ), $role ) );
	}

	public static function log_activated_plugin( $plugin ) {
		self::record_event( 'plugin_activated', __( 'Activated plugin: ', 'vss-security-scan' ) . $plugin );
	}

	public static function log_deactivated_plugin( $plugin ) {
		self::record_event( 'plugin_deactivated', __( 'Deactivated plugin: ', 'vss-security-scan' ) . $plugin );
	}

	public static function log_switch_theme( $new_name ) {
		self::record_event( 'theme_switched', __( 'Switched theme to: ', 'vss-security-scan' ) . $new_name );
	}
}
