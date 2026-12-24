<?php
/**
 * Plugin Name:       Site Security & Anomaly Scanner
 * Plugin URI:        https://vietnam-operations.com/
 * Description:       Quét toàn diện mã độc, file bị khóa quyền thực thi (SiteGround), kiểm tra toàn vẹn WordPress Core, phân tích hành vi bất thường từ trước đến nay (Database, Users, Cron, Logs) và đánh giá bảo mật toàn site.
 * Version:           1.0.1
 * Author:            Security Audit Team
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Text Domain:       vss-security-scan
 * Domain Path:       /languages
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'VSS_VERSION', '1.0.1' );
define( 'VSS_PLUGIN_FILE', __FILE__ );
define( 'VSS_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'VSS_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'VSS_QUARANTINE_DIR', WP_CONTENT_DIR . '/vss-quarantine' );

require_once VSS_PLUGIN_DIR . 'includes/class-vss-hardening.php';
require_once VSS_PLUGIN_DIR . 'includes/class-vss-antispam.php';
require_once VSS_PLUGIN_DIR . 'includes/class-vss-file-scanner.php';
require_once VSS_PLUGIN_DIR . 'includes/class-vss-core-integrity.php';
require_once VSS_PLUGIN_DIR . 'includes/class-vss-forensics.php';
require_once VSS_PLUGIN_DIR . 'includes/class-vss-security-audit.php';
require_once VSS_PLUGIN_DIR . 'includes/class-vss-quarantine.php';
require_once VSS_PLUGIN_DIR . 'includes/class-vss-admin.php';

/**
 * Ensure quarantine directory is protected on activation.
 */
function vss_activate_plugin() {
	VSS_Quarantine::ensure_quarantine_dir();
}
register_activation_hook( __FILE__, 'vss_activate_plugin' );

/**
 * Override plugin locale when user selects a specific language in Settings.
 */
function vss_filter_plugin_locale( $locale, $domain ) {
	if ( $domain === 'vss-security-scan' && class_exists( 'VSS_Hardening' ) ) {
		$settings = VSS_Hardening::get_settings();
		if ( ! empty( $settings['ui_language'] ) && $settings['ui_language'] !== 'auto' ) {
			return $settings['ui_language'];
		}
	}
	return $locale;
}
add_filter( 'plugin_locale', 'vss_filter_plugin_locale', 10, 2 );

/**
 * Initialize runtime protections, translations, and admin interface.
 */
function vss_init_plugin() {
	load_plugin_textdomain( 'vss-security-scan', false, dirname( plugin_basename( __FILE__ ) ) . '/languages' );
	VSS_Hardening::init();
	VSS_AntiSpam::init();
	if ( is_admin() ) {
		new VSS_Admin();
	}
}
add_action( 'plugins_loaded', 'vss_init_plugin' );
