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
			'disable_xmlrpc'          => false,
			'block_rest_users'        => false,
			'block_author_enum'       => false,
			'protect_uploads_htaccess'=> false,
			'hide_wp_version_headers' => false,
			'enable_activity_log'     => true,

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
			} else {
				$clean[ $key ] = ! empty( $input[ $key ] );
			}
		}

		update_option( self::OPTION_SETTINGS, $clean, false );
		self::sync_uploads_htaccess( $clean['protect_uploads_htaccess'] );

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

		// 6. Lightweight internal activity logger.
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
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';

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
