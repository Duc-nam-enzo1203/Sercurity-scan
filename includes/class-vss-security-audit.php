<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class VSS_Security_Audit {

	/**
	 * Run full-site security posture & configuration audit.
	 *
	 * @return array
	 */
	public static function run() {
		global $wpdb;

		$checks   = array();
		$settings = class_exists( 'VSS_Hardening' ) ? VSS_Hardening::get_settings() : array();

		// 1. DISALLOW_FILE_EDIT (constant or VSS_Hardening runtime block)
		$file_edit_const    = defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT;
		$file_edit_runtime  = ! empty( $settings['block_file_edit'] );
		$file_edit_disabled = $file_edit_const || $file_edit_runtime;
		$checks[] = array(
			'id'             => 'disallow_file_edit',
			'title'          => __( 'Disable Plugin/Theme File Editing in Admin (DISALLOW_FILE_EDIT)', 'vss-security-scan' ),
			'status'         => $file_edit_disabled ? 'pass' : 'fail',
			'current'        => $file_edit_const ? __( 'Enabled (wp-config.php)', 'vss-security-scan' ) : ( $file_edit_runtime ? __( 'Enabled (via Security Scan)', 'vss-security-scan' ) : __( 'Disabled', 'vss-security-scan' ) ),
			'recommendation' => __( 'Enable "Block Theme/Plugin editing in Admin" in the Settings & Hardening tab or add define(\'DISALLOW_FILE_EDIT\', true); to wp-config.php.', 'vss-security-scan' ),
		);

		// 2. WP_DEBUG & WP_DEBUG_DISPLAY
		$debug_on      = defined( 'WP_DEBUG' ) && WP_DEBUG;
		$debug_display = defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY;
		$checks[] = array(
			'id'             => 'wp_debug',
			'title'          => __( 'Disable Debug Display on Production (WP_DEBUG_DISPLAY)', 'vss-security-scan' ),
			'status'         => ( $debug_on && $debug_display ) ? 'warn' : 'pass',
			'current'        => sprintf( 'WP_DEBUG=%s, WP_DEBUG_DISPLAY=%s', $debug_on ? 'true' : 'false', $debug_display ? 'true' : 'false' ),
			'recommendation' => __( 'Set WP_DEBUG_DISPLAY to false on production to avoid leaking server paths.', 'vss-security-scan' ),
		);

		// 3. Database Table Prefix
		$default_prefix = ( $wpdb->prefix === 'wp_' );
		$checks[] = array(
			'id'             => 'db_prefix',
			'title'          => __( 'Database Table Prefix', 'vss-security-scan' ),
			'status'         => $default_prefix ? 'warn' : 'pass',
			'current'        => $wpdb->prefix,
			'recommendation' => $default_prefix ? __( 'Using default wp_ prefix. Consider a custom prefix to reduce automated SQL injection risk.', 'vss-security-scan' ) : __( 'Using custom table prefix.', 'vss-security-scan' ),
		);

		// 4. PHP Version
		$php_ok = version_compare( PHP_VERSION, '8.1.0', '>=' );
		$checks[] = array(
			'id'             => 'php_version',
			'title'          => __( 'PHP Version', 'vss-security-scan' ),
			'status'         => $php_ok ? 'pass' : 'warn',
			'current'        => PHP_VERSION,
			'recommendation' => $php_ok ? __( 'PHP version is actively supported with security updates.', 'vss-security-scan' ) : __( 'Upgrade PHP to 8.1+ or 8.2/8.3 in SiteGround Site Tools.', 'vss-security-scan' ),
		);

		// 5. HTTPS / FORCE_SSL_ADMIN
		$ssl_ok = is_ssl() || ( defined( 'FORCE_SSL_ADMIN' ) && FORCE_SSL_ADMIN );
		$checks[] = array(
			'id'             => 'ssl_admin',
			'title'          => __( 'HTTPS & FORCE_SSL_ADMIN', 'vss-security-scan' ),
			'status'         => $ssl_ok ? 'pass' : 'warn',
			'current'        => is_ssl() ? __( 'HTTPS active', 'vss-security-scan' ) : __( 'HTTP (or local)', 'vss-security-scan' ),
			'recommendation' => __( 'Ensure site-wide HTTPS and define(\'FORCE_SSL_ADMIN\', true); on production.', 'vss-security-scan' ),
		);

		// 6. Uploads PHP execution protection
		$uploads_dir      = wp_upload_dir();
		$uploads_htaccess = trailingslashit( $uploads_dir['basedir'] ) . '.htaccess';
		$uploads_protected = false;
		if ( file_exists( $uploads_htaccess ) && is_readable( $uploads_htaccess ) ) {
			$ht_content = (string) @file_get_contents( $uploads_htaccess );
			if ( stripos( $ht_content, 'php' ) !== false && ( stripos( $ht_content, 'Deny' ) !== false || stripos( $ht_content, 'Require all denied' ) !== false || stripos( $ht_content, 'engine off' ) !== false ) ) {
				$uploads_protected = true;
			}
		}
		$checks[] = array(
			'id'             => 'uploads_php_block',
			'title'          => __( 'Block PHP Execution in wp-content/uploads/', 'vss-security-scan' ),
			'status'         => $uploads_protected ? 'pass' : 'fail',
			'current'        => $uploads_protected ? __( 'Protected by uploads/.htaccess', 'vss-security-scan' ) : __( 'No PHP execution block in uploads/.htaccess', 'vss-security-scan' ),
			'recommendation' => __( 'Enable "Block PHP execution in wp-content/uploads/" in Settings & Hardening to prevent webshell uploads.', 'vss-security-scan' ),
		);

		// 7. High-risk File Manager / Editor Plugins
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$all_plugins     = get_plugins();
		$active_plugins  = (array) get_option( 'active_plugins', array() );
		$risky_keywords  = array( 'wpide', 'file-manager', 'wp-file-manager', 'filemanager', 'code-snippets' );
		$risky_found     = array();
		$inactive_count  = 0;

		foreach ( $all_plugins as $plugin_file => $plugin_data ) {
			$is_active = in_array( $plugin_file, $active_plugins, true );
			if ( ! $is_active ) {
				$inactive_count++;
			}
			foreach ( $risky_keywords as $kw ) {
				if ( stripos( $plugin_file, $kw ) !== false ) {
					$risky_found[] = $plugin_data['Name'] . ' (' . ( $is_active ? __( 'ACTIVE', 'vss-security-scan' ) : __( 'inactive', 'vss-security-scan' ) ) . ')';
				}
			}
		}

		$checks[] = array(
			'id'             => 'risky_plugins',
			'title'          => __( 'File Manager / Direct Code Editor Plugins (File Manager / WPide)', 'vss-security-scan' ),
			'status'         => empty( $risky_found ) ? 'pass' : 'fail',
			'current'        => empty( $risky_found ) ? __( 'None detected', 'vss-security-scan' ) : implode( ', ', $risky_found ),
			'recommendation' => __( 'Remove plugins like WPide or File Manager if not strictly needed — they are prime targets for attackers.', 'vss-security-scan' ),
		);

		// 8. Inactive plugins & pending updates
		$update_plugins = get_site_transient( 'update_plugins' );
		$outdated_plugins = ( is_object( $update_plugins ) && ! empty( $update_plugins->response ) ) ? count( $update_plugins->response ) : 0;
		$update_themes  = get_site_transient( 'update_themes' );
		$outdated_themes = ( is_object( $update_themes ) && ! empty( $update_themes->response ) ) ? count( $update_themes->response ) : 0;

		$checks[] = array(
			'id'             => 'outdated_extensions',
			'title'          => __( 'Outdated Plugins/Themes & Inactive Plugins', 'vss-security-scan' ),
			'status'         => ( $outdated_plugins > 0 || $outdated_themes > 0 || $inactive_count > 2 ) ? 'warn' : 'pass',
			'current'        => sprintf( __( '%1$d plugins need update, %2$d themes need update, %3$d inactive plugins', 'vss-security-scan' ), $outdated_plugins, $outdated_themes, $inactive_count ),
			'recommendation' => __( 'Update all plugins/themes to the latest versions and delete unused plugins/themes.', 'vss-security-scan' ),
		);

		// 9. xmlrpc.php
		$xmlrpc_exists  = file_exists( ABSPATH . 'xmlrpc.php' );
		$xmlrpc_blocked = ! empty( $settings['disable_xmlrpc'] );
		$checks[] = array(
			'id'             => 'xmlrpc',
			'title'          => __( 'XML-RPC Status (xmlrpc.php)', 'vss-security-scan' ),
			'status'         => ( ! $xmlrpc_exists || $xmlrpc_blocked ) ? 'pass' : 'warn',
			'current'        => $xmlrpc_blocked ? __( 'Blocked by Security Scan', 'vss-security-scan' ) : ( $xmlrpc_exists ? __( 'xmlrpc.php exists (not blocked)', 'vss-security-scan' ) : __( 'Not present', 'vss-security-scan' ) ),
			'recommendation' => __( 'Enable "Disable XML-RPC" in Settings & Hardening if you do not use Jetpack or the WordPress mobile app.', 'vss-security-scan' ),
		);

		// 10. wp-config.php permissions
		$wp_config_path = ABSPATH . 'wp-config.php';
		$wp_config_perm = file_exists( $wp_config_path ) ? sprintf( '%04o', @fileperms( $wp_config_path ) & 0777 ) : 'not_found';
		$perm_ok        = in_array( $wp_config_perm, array( '0400', '0440', '0444', '0600', '0640', '0644' ), true );
		$checks[] = array(
			'id'             => 'wp_config_perms',
			'title'          => __( 'wp-config.php File Permissions', 'vss-security-scan' ),
			'status'         => $perm_ok ? 'pass' : 'warn',
			'current'        => $wp_config_perm,
			'recommendation' => __( 'Recommended chmod 0440, 0600, or 0644 for wp-config.php on Linux hosting.', 'vss-security-scan' ),
		);

		// 11. Comment Anti-Spam Protection
		$antispam_on = ! empty( $settings['antispam_comments'] ) || ! empty( $settings['antispam_disable_comments'] );
		$checks[]    = array(
			'id'             => 'antispam',
			'title'          => __( 'Comment & Pingback Anti-Spam Protection', 'vss-security-scan' ),
			'status'         => $antispam_on ? 'pass' : 'warn',
			'current'        => ! empty( $settings['antispam_disable_comments'] ) ? __( 'Comments disabled site-wide', 'vss-security-scan' ) : ( $antispam_on ? __( 'Enabled (via Security Scan)', 'vss-security-scan' ) : __( 'Disabled', 'vss-security-scan' ) ),
			'recommendation' => __( 'Enable "Comment Anti-Spam Protection" (or disable comments) in Hardening & Settings to prevent automated spam.', 'vss-security-scan' ),
		);

		// Compute score.
		$total_weight = count( $checks );
		$score_sum    = 0;
		foreach ( $checks as $c ) {
			if ( $c['status'] === 'pass' ) {
				$score_sum += 1;
			} elseif ( $c['status'] === 'warn' ) {
				$score_sum += 0.5;
			}
		}
		$score = $total_weight > 0 ? (int) round( ( $score_sum / $total_weight ) * 100 ) : 0;

		return array(
			'score'  => $score,
			'checks' => $checks,
		);
	}
}
