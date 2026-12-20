<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class VSS_Forensics {

	/**
	 * Run full retrospective & behavioral anomaly forensics.
	 *
	 * @return array
	 */
	public static function run() {
		return array(
			'users'          => self::audit_users(),
			'options'        => self::audit_options(),
			'cron'           => self::audit_cron(),
			'db_injections'  => self::scan_db_injections(),
			'sgs_logs'       => self::read_sgs_logs(),
			'vss_logs'       => class_exists( 'VSS_Hardening' ) ? VSS_Hardening::get_activity_logs() : array(),
			'disk_logs'      => self::read_disk_logs(),
		);
	}

	/**
	 * Audit privileged users, registration settings, and active sessions.
	 */
	private static function audit_users() {
		global $wpdb;

		$admin_users = get_users(
			array(
				'role__in' => array( 'administrator', 'editor' ),
				'orderby'  => 'registered',
				'order'    => 'DESC',
			)
		);

		$now          = time();
		$thirty_days  = 30 * DAY_IN_SECONDS;
		$list         = array();
		$anomalies    = array();

		foreach ( $admin_users as $user ) {
			$reg_ts   = strtotime( $user->user_registered );
			$is_new   = $reg_ts && ( $now - $reg_ts ) <= $thirty_days;
			$sessions = get_user_meta( $user->ID, 'session_tokens', true );
			$sess_cnt = is_array( $sessions ) ? count( $sessions ) : 0;
			$roles    = is_array( $user->roles ) ? implode( ', ', $user->roles ) : '';

			$list[] = array(
				'id'         => (int) $user->ID,
				'login'      => $user->user_login,
				'email'      => $user->user_email,
				'roles'      => $roles,
				'registered' => $user->user_registered,
				'is_recent'  => $is_new,
				'sessions'   => $sess_cnt,
			);

			if ( $is_new && in_array( 'administrator', (array) $user->roles, true ) ) {
				$anomalies[] = sprintf(
					__( 'Administrator account "%1$s" (%2$s) was recently created within the last 30 days (%3$s).', 'vss-security-scan' ),
					$user->user_login,
					$user->user_email,
					$user->user_registered
				);
			}
		}

		// Check raw usermeta for hidden/corrupted administrator capabilities.
		$cap_key = $wpdb->get_blog_prefix() . 'capabilities';
		$raw_admins = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT u.ID, u.user_login, u.user_email, u.user_registered, m.meta_value
				 FROM {$wpdb->users} u
				 INNER JOIN {$wpdb->usermeta} m ON u.ID = m.user_id
				 WHERE m.meta_key = %s AND m.meta_value LIKE %s",
				$cap_key,
				'%administrator%'
			),
			ARRAY_A
		);

		if ( get_option( 'users_can_register' ) && get_option( 'default_role' ) === 'administrator' ) {
			$anomalies[] = __( 'DANGER: "Anyone can register" is enabled with Default Role set to Administrator!', 'vss-security-scan' );
		}

		return array(
			'privileged_users' => $list,
			'raw_admin_count'  => is_array( $raw_admins ) ? count( $raw_admins ) : 0,
			'users_can_reg'    => (bool) get_option( 'users_can_register' ),
			'default_role'     => (string) get_option( 'default_role' ),
			'anomalies'        => $anomalies,
		);
	}

	/**
	 * Audit critical wp_options for hijacking or suspicious values.
	 */
	private static function audit_options() {
		global $wpdb;

		$siteurl = (string) get_option( 'siteurl' );
		$home    = (string) get_option( 'home' );
		$email   = (string) get_option( 'admin_email' );
		$active  = (array) get_option( 'active_plugins', array() );

		$anomalies = array();

		$site_host = wp_parse_url( $siteurl, PHP_URL_HOST );
		$home_host = wp_parse_url( $home, PHP_URL_HOST );
		if ( $site_host && $home_host && $site_host !== $home_host ) {
			$anomalies[] = sprintf( __( 'siteurl (%1$s) and home (%2$s) hosts do not match!', 'vss-security-scan' ), $siteurl, $home );
		}

		// Check if any active plugin file is missing from disk.
		foreach ( $active as $plugin_rel ) {
			if ( ! file_exists( WP_PLUGIN_DIR . '/' . $plugin_rel ) ) {
				$anomalies[] = __( 'Plugin is active in DB but missing on disk: ', 'vss-security-scan' ) . $plugin_rel;
			}
		}

		// Check for unusually large autoloaded options (> 200 KB) which sometimes hide injected payloads.
		$large_options = $wpdb->get_results(
			"SELECT option_name, LENGTH(option_value) AS size_bytes
			 FROM {$wpdb->options}
			 WHERE autoload IN ('yes', 'on', 'auto', 'auto-on')
			   AND LENGTH(option_value) > 204800
			 ORDER BY size_bytes DESC
			 LIMIT 20",
			ARRAY_A
		);

		return array(
			'siteurl'       => $siteurl,
			'home'          => $home,
			'admin_email'   => $email,
			'active_count'  => count( $active ),
			'large_options' => is_array( $large_options ) ? $large_options : array(),
			'anomalies'     => $anomalies,
		);
	}

	/**
	 * Audit scheduled WP-Cron events for suspicious/unknown hooks.
	 */
	private static function audit_cron() {
		$crons      = _get_cron_array();
		$hooks      = array();
		$suspicious = array();

		$known_prefixes = array(
			'wp_', 'wc_', 'woocommerce_', 'action_scheduler_', 'rank_math', 'litespeed_',
			'sg_', 'siteground_', 'wp_mail_smtp', 'flamingo', 'wpcf7', 'ai1wm_', 'foxtool',
			'delete_expired_transients', 'recovery_mode', 'publish_future_post',
		);

		if ( is_array( $crons ) ) {
			foreach ( $crons as $timestamp => $cron_hooks ) {
				if ( ! is_array( $cron_hooks ) ) {
					continue;
				}
				foreach ( $cron_hooks as $hook => $events ) {
					$is_known = false;
					foreach ( $known_prefixes as $prefix ) {
						if ( stripos( $hook, $prefix ) === 0 || strpos( $hook, $prefix ) !== false ) {
							$is_known = true;
							break;
						}
					}
					$entry = array(
						'hook'      => $hook,
						'next_run'  => gmdate( 'Y-m-d H:i:s', (int) $timestamp ),
						'known'     => $is_known,
					);
					$hooks[] = $entry;
					if ( ! $is_known ) {
						$suspicious[] = $entry;
					}
				}
			}
		}

		return array(
			'total_hooks' => count( $hooks ),
			'suspicious'  => $suspicious,
			'all_hooks'   => array_slice( $hooks, 0, 60 ),
		);
	}

	/**
	 * Scan wp_posts, wp_postmeta, wp_comments, and wp_options for injected scripts/spam.
	 */
	private static function scan_db_injections() {
		global $wpdb;

		$findings = array();

		// 1. wp_posts suspicious patterns.
		$post_hits = $wpdb->get_results(
			"SELECT ID, post_type, post_status, post_title, post_modified_gmt
			 FROM {$wpdb->posts}
			 WHERE post_status != 'trash'
			   AND (
			     post_content LIKE '%<script%'
			     OR post_content LIKE '%eval(%'
			     OR post_content LIKE '%atob(%'
			     OR post_content LIKE '%fromCharCode%'
			     OR post_content LIKE '%document.write(%'
			     OR post_content LIKE '%<iframe%'
			   )
			 ORDER BY post_modified_gmt DESC
			 LIMIT 50",
			ARRAY_A
		);

		if ( is_array( $post_hits ) ) {
			foreach ( $post_hits as $row ) {
				$findings[] = array(
					'table'    => $wpdb->posts,
					'id'       => (int) $row['ID'],
					'type'     => $row['post_type'] . ' (' . $row['post_status'] . ')',
					'title'    => $row['post_title'],
					'modified' => $row['post_modified_gmt'],
					'reason'   => __( 'Contains <script>/<iframe> tag or suspicious JS calls (eval/atob/fromCharCode/document.write)', 'vss-security-scan' ),
				);
			}
		}

		// 2. wp_postmeta suspicious patterns.
		$meta_hits = $wpdb->get_results(
			"SELECT meta_id, post_id, meta_key
			 FROM {$wpdb->postmeta}
			 WHERE meta_value LIKE '%<script%'
			    OR meta_value LIKE '%eval(base64_decode%'
			    OR meta_value LIKE '%atob(%'
			 LIMIT 30",
			ARRAY_A
		);

		if ( is_array( $meta_hits ) ) {
			foreach ( $meta_hits as $row ) {
				$findings[] = array(
					'table'    => $wpdb->postmeta,
					'id'       => (int) $row['post_id'],
					'type'     => 'meta: ' . $row['meta_key'],
					'title'    => 'meta_id #' . $row['meta_id'],
					'modified' => '',
					'reason'   => __( 'Postmeta contains <script> or suspicious decode payload', 'vss-security-scan' ),
				);
			}
		}

		// 3. wp_comments XSS/script injection.
		$comment_hits = $wpdb->get_results(
			"SELECT comment_ID, comment_author, comment_date_gmt
			 FROM {$wpdb->comments}
			 WHERE comment_content LIKE '%<script%'
			    OR comment_content LIKE '%onerror=%'
			    OR comment_content LIKE '%onload=%'
			 LIMIT 30",
			ARRAY_A
		);

		if ( is_array( $comment_hits ) ) {
			foreach ( $comment_hits as $row ) {
				$findings[] = array(
					'table'    => $wpdb->comments,
					'id'       => (int) $row['comment_ID'],
					'type'     => 'comment',
					'title'    => 'Author: ' . $row['comment_author'],
					'modified' => $row['comment_date_gmt'],
					'reason'   => __( 'Comment contains <script> tag or XSS event handler', 'vss-security-scan' ),
				);
			}
		}

		return $findings;
	}

	/**
	 * Read historical activity logs from SiteGround Security (sg-security) if installed.
	 */
	private static function read_sgs_logs() {
		global $wpdb;

		$events_table   = $wpdb->prefix . 'sgs_log_events';
		$visitors_table = $wpdb->prefix . 'sgs_log_visitors';

		$exists = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $events_table ) );
		if ( $exists !== $events_table ) {
			return array(
				'available' => false,
				'message'   => sprintf( __( 'SiteGround Security log table (%s) not found.', 'vss-security-scan' ), $events_table ),
			);
		}

		$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `{$events_table}`" );
		$range = $wpdb->get_row( "SELECT MIN(ts) AS min_ts, MAX(ts) AS max_ts FROM `{$events_table}`", ARRAY_A );

		$top_codes = $wpdb->get_results(
			"SELECT code, COUNT(*) AS cnt
			 FROM `{$events_table}`
			 GROUP BY code
			 ORDER BY cnt DESC
			 LIMIT 20",
			ARRAY_A
		);

		$recent_events = $wpdb->get_results(
			"SELECT e.id, e.ts, e.code, e.description, e.action, e.object_id, e.type, v.ip
			 FROM `{$events_table}` e
			 LEFT JOIN `{$visitors_table}` v ON e.visitor_id = v.id
			 ORDER BY e.ts DESC
			 LIMIT 60",
			ARRAY_A
		);

		$top_ips = $wpdb->get_results(
			"SELECT v.ip, COUNT(*) AS cnt
			 FROM `{$events_table}` e
			 INNER JOIN `{$visitors_table}` v ON e.visitor_id = v.id
			 GROUP BY v.ip
			 ORDER BY cnt DESC
			 LIMIT 15",
			ARRAY_A
		);

		return array(
			'available'     => true,
			'total_events'  => $total,
			'earliest'      => ! empty( $range['min_ts'] ) ? gmdate( 'Y-m-d H:i:s', (int) $range['min_ts'] ) : '',
			'latest'        => ! empty( $range['max_ts'] ) ? gmdate( 'Y-m-d H:i:s', (int) $range['max_ts'] ) : '',
			'top_codes'     => is_array( $top_codes ) ? $top_codes : array(),
			'top_ips'       => is_array( $top_ips ) ? $top_ips : array(),
			'recent_events' => is_array( $recent_events ) ? $recent_events : array(),
		);
	}

	/**
	 * Inspect local WP/SiteGround log files if present.
	 */
	private static function read_disk_logs() {
		$candidates = array(
			'wp-content/debug.log'               => WP_CONTENT_DIR . '/debug.log',
			'wp-content/siteground-migrator.log' => WP_CONTENT_DIR . '/siteground-migrator.log',
		);

		$logs = array();
		foreach ( $candidates as $label => $path ) {
			if ( ! file_exists( $path ) || ! is_readable( $path ) ) {
				continue;
			}
			$size = (int) @filesize( $path );
			// Read last 16 KB safely.
			$fp = @fopen( $path, 'rb' );
			$tail = '';
			if ( $fp ) {
				if ( $size > 16384 ) {
					fseek( $fp, -16384, SEEK_END );
				}
				$tail = fread( $fp, 16384 );
				fclose( $fp );
			}
			$lines = array_filter( explode( "\n", str_replace( "\r", '', (string) $tail ) ) );
			$logs[] = array(
				'file'       => $label,
				'size_bytes' => $size,
				'mtime'      => gmdate( 'Y-m-d H:i:s', (int) @filemtime( $path ) ),
				'tail_lines' => array_slice( $lines, -40 ),
			);
		}

		return $logs;
	}
}
