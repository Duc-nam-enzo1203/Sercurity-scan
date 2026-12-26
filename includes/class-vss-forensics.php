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

		$now          = time();
		$thirty_days  = 30 * DAY_IN_SECONDS;
		$list         = array();
		$anomalies    = array();

		try {
			$admin_users = get_users(
				array(
					'role__in' => array( 'administrator', 'editor' ),
					'orderby'  => 'registered',
					'order'    => 'DESC',
				)
			);
		} catch ( Throwable $e ) {
			$admin_users = array();
			$anomalies[] = sprintf(
				__( 'CRITICAL: A hooked plugin or malware crashed during user enumeration (%1$s in %2$s:%3$d).', 'vss-security-scan' ),
				$e->getMessage(),
				basename( $e->getFile() ),
				$e->getLine()
			);
		}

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
			"SELECT ID, post_type, post_status, post_title, post_modified_gmt, post_content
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
				if ( self::is_only_trusted_embeds( (string) $row['post_content'] ) ) {
					continue;
				}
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

		// 4. wp_options suspicious scripts/headers/transients (e.g. WPCode / IHAF / C2 transients).
		$option_hits = $wpdb->get_results(
			"SELECT option_name, LENGTH(option_value) AS size_bytes
			 FROM {$wpdb->options}
			 WHERE option_name NOT LIKE 'vss\_%'
			   AND (
			     option_name LIKE '%cf\_cdn%'
			     OR option_value LIKE '%cf-boot%'
			     OR option_value LIKE '%cf-hs%'
			     OR option_value LIKE '%embed.js?v=%'
			     OR option_value LIKE '%eval(base64_decode%'
			     OR (
			       option_name IN ('ihaf_insert_header', 'ihaf_insert_footer', 'ihaf_insert_body', 'hefo')
			       AND (
			         option_value LIKE '%<script%'
			         OR option_value LIKE '%atob(%'
			         OR option_value LIKE '%fromCharCode%'
			       )
			     )
			   )
			 LIMIT 30",
			ARRAY_A
		);

		if ( is_array( $option_hits ) ) {
			foreach ( $option_hits as $row ) {
				$findings[] = array(
					'table'    => $wpdb->options,
					'id'       => 0,
					'type'     => 'option (' . (int) $row['size_bytes'] . ' bytes)',
					'title'    => $row['option_name'],
					'modified' => '',
					'reason'   => __( 'Option contains suspicious script, header injection, or C2 transient', 'vss-security-scan' ),
				);
			}
		}

		// 5. Code Snippets table (if plugin is installed) for obfuscated/suspicious snippets.
		$snippets_table = $wpdb->prefix . 'snippets';
		$has_snippets   = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $snippets_table ) );
		if ( $has_snippets === $snippets_table ) {
			$snippet_hits = $wpdb->get_results(
				"SELECT id, name, active, modified
				 FROM `{$snippets_table}`
				 WHERE code LIKE '%cf-boot%'
				    OR code LIKE '%embed.js?v=%'
				    OR code LIKE '%base64_decode%'
				    OR code LIKE '%gzuncompress%'
				    OR code LIKE '%gzinflate%'
				    OR code LIKE '%atob(%'
				    OR code LIKE '%fromCharCode%'
				    OR code LIKE '%eval(%'
				 LIMIT 30",
				ARRAY_A
			);

			if ( is_array( $snippet_hits ) ) {
				foreach ( $snippet_hits as $row ) {
					$findings[] = array(
						'table'    => $snippets_table,
						'id'       => (int) $row['id'],
						'type'     => 'snippet (' . ( ! empty( $row['active'] ) ? 'active' : 'inactive' ) . ')',
						'title'    => $row['name'],
						'modified' => (string) $row['modified'],
						'reason'   => __( 'Code Snippet contains obfuscation, decode, or suspicious JS calls', 'vss-security-scan' ),
					);
				}
			}
		}

		// 6. Header Footer Code Manager (HFCM) & WPCodeBox tables (if installed).
		$extra_snippet_tables = array(
			$wpdb->prefix . 'hfcm_scripts'  => array( 'col' => 'snippet', 'label' => 'HFCM script', 'name_col' => 'name', 'status_col' => 'status' ),
			$wpdb->prefix . 'wpcb_snippets' => array( 'col' => 'code', 'label' => 'WPCodeBox snippet', 'name_col' => 'title', 'status_col' => 'enabled' ),
		);
		foreach ( $extra_snippet_tables as $tbl => $cfg ) {
			if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $tbl ) ) !== $tbl ) {
				continue;
			}
			$col        = $cfg['col'];
			$name_col   = $cfg['name_col'];
			$status_col = $cfg['status_col'];
			$hits       = $wpdb->get_results(
				"SELECT id, `{$name_col}` AS title, `{$status_col}` AS state
				 FROM `{$tbl}`
				 WHERE `{$col}` LIKE '%cf-boot%'
				    OR `{$col}` LIKE '%embed.js?v=%'
				    OR `{$col}` LIKE '%base64_decode%'
				    OR `{$col}` LIKE '%gzuncompress%'
				    OR `{$col}` LIKE '%gzinflate%'
				    OR `{$col}` LIKE '%atob(%'
				    OR `{$col}` LIKE '%fromCharCode%'
				    OR `{$col}` LIKE '%eval(%'
				 LIMIT 30",
				ARRAY_A
			);
			if ( is_array( $hits ) ) {
				foreach ( $hits as $row ) {
					$findings[] = array(
						'table'    => $tbl,
						'id'       => (int) $row['id'],
						'type'     => $cfg['label'] . ' (' . $row['state'] . ')',
						'title'    => (string) $row['title'],
						'modified' => '',
						'reason'   => __( 'Snippet contains obfuscation, decode, or suspicious JS calls', 'vss-security-scan' ),
					);
				}
			}
		}

		// 7. Full-DB sweep across all remaining tables (text/varchar/blob columns).
		$already_scanned = array(
			$wpdb->posts,
			$wpdb->postmeta,
			$wpdb->comments,
			$wpdb->options,
			$wpdb->prefix . 'snippets',
			$wpdb->prefix . 'hfcm_scripts',
			$wpdb->prefix . 'wpcb_snippets',
			$wpdb->prefix . 'sgs_log_events',
			$wpdb->prefix . 'actionscheduler_logs',
		);

		$all_tables = $wpdb->get_col( 'SHOW TABLES' );
		if ( is_array( $all_tables ) ) {
			foreach ( $all_tables as $tbl ) {
				if ( in_array( $tbl, $already_scanned, true ) ) {
					continue;
				}
				$cols = $wpdb->get_results( "SHOW COLUMNS FROM `{$tbl}`", ARRAY_A );
				if ( ! is_array( $cols ) || empty( $cols ) ) {
					continue;
				}
				$text_cols = array();
				$pk_col    = $cols[0]['Field'];
				foreach ( $cols as $col_info ) {
					if ( isset( $col_info['Key'] ) && $col_info['Key'] === 'PRI' ) {
						$pk_col = $col_info['Field'];
					}
					if ( preg_match( '/^(?:var)?char|text|mediumtext|longtext|tinytext|blob/i', (string) $col_info['Type'] ) ) {
						$text_cols[] = $col_info['Field'];
					}
				}
				if ( empty( $text_cols ) ) {
					continue;
				}

				$where_parts = array();
				foreach ( $text_cols as $tc ) {
					$where_parts[] = "(`{$tc}` LIKE '%<script%' OR `{$tc}` LIKE '%<iframe%' OR `{$tc}` LIKE '%eval(%' OR `{$tc}` LIKE '%atob(%' OR `{$tc}` LIKE '%fromCharCode%' OR `{$tc}` LIKE '%cf-boot%' OR `{$tc}` LIKE '%embed.js?v=%' OR `{$tc}` LIKE '%base64_decode%' OR `{$tc}` LIKE '%gzinflate%' OR `{$tc}` LIKE '%gzuncompress%' OR `{$tc}` LIKE '%__cf_cdn%')";
				}
				$sql  = "SELECT `{$pk_col}` AS row_id FROM `{$tbl}` WHERE " . implode( ' OR ', $where_parts ) . ' LIMIT 15';
				$hits = $wpdb->get_results( $sql, ARRAY_A );
				if ( is_array( $hits ) ) {
					foreach ( $hits as $row ) {
						$findings[] = array(
							'table'    => $tbl,
							'id'       => is_numeric( $row['row_id'] ) ? (int) $row['row_id'] : 0,
							'type'     => 'full-db-sweep',
							'title'    => $pk_col . ' #' . $row['row_id'],
							'modified' => '',
							'reason'   => __( 'Table row contains suspicious script, iframe, or obfuscated decode payload', 'vss-security-scan' ),
						);
					}
				}
			}
		}

		return $findings;
	}

	/**
	 * Return true ONLY if post_content has no script/obfuscation indicators
	 * and every <iframe> points strictly to an HTTPS trusted embed provider.
	 *
	 * @param string $content Post content.
	 * @return bool
	 */
	private static function is_only_trusted_embeds( $content ) {
		if ( preg_match( '/<script|\beval\s*\(|\batob\s*\(|fromCharCode|document\.write\s*\(|cf-boot|on(?:load|error|mouseover)\s*=/i', $content ) ) {
			return false;
		}
		if ( ! preg_match_all( '/<iframe\b[^>]*>/i', $content, $iframes ) ) {
			return false;
		}
		$trusted_hosts = array(
			'youtube.com',
			'www.youtube.com',
			'www.youtube-nocookie.com',
			'youtu.be',
			'player.vimeo.com',
			'www.google.com',
			'maps.google.com',
			'www.facebook.com',
		);
		foreach ( $iframes[0] as $tag ) {
			if ( ! preg_match( '/\bsrc\s*=\s*["\']([^"\']+)["\']/i', $tag, $src_match ) ) {
				return false;
			}
			$url    = html_entity_decode( $src_match[1], ENT_QUOTES, 'UTF-8' );
			$scheme = strtolower( (string) wp_parse_url( $url, PHP_URL_SCHEME ) );
			$host   = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
			if ( $scheme !== 'https' || ! in_array( $host, $trusted_hosts, true ) ) {
				return false;
			}
			// For www.google.com, only allow /maps paths.
			if ( $host === 'www.google.com' ) {
				$path = (string) wp_parse_url( $url, PHP_URL_PATH );
				if ( strpos( $path, '/maps' ) !== 0 ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Collect database bloat statistics and table sizes for optimization.
	 *
	 * @return array
	 */
	public static function get_db_optimize_stats() {
		global $wpdb;

		$revisions   = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = 'revision'" );
		$auto_drafts = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_status = 'auto-draft'" );
		$trashed     = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_status = 'trash'" );
		$spam_trash  = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->comments} WHERE comment_approved IN ('spam', 'trash')" );

		$now                = time();
		$expired_transients = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->options}
				 WHERE (option_name LIKE '\_transient\_timeout\_%' OR option_name LIKE '\_site\_transient\_timeout\_%')
				   AND CAST(option_value AS UNSIGNED) > 0
				   AND CAST(option_value AS UNSIGNED) < %d",
				$now
			)
		);

		$orphaned_postmeta = (int) $wpdb->get_var(
			"SELECT COUNT(*) FROM {$wpdb->postmeta} pm
			 LEFT JOIN {$wpdb->posts} p ON p.ID = pm.post_id
			 WHERE p.ID IS NULL"
		);

		$tables_status = $wpdb->get_results( 'SHOW TABLE STATUS', ARRAY_A );
		$tables_count  = 0;
		$total_bytes   = 0;
		$overhead      = 0;
		if ( is_array( $tables_status ) ) {
			$tables_count = count( $tables_status );
			foreach ( $tables_status as $st ) {
				$total_bytes += (int) ( $st['Data_length'] ?? 0 ) + (int) ( $st['Index_length'] ?? 0 );
				$overhead    += (int) ( $st['Data_free'] ?? 0 );
			}
		}

		return array(
			'revisions'           => $revisions,
			'auto_drafts'         => $auto_drafts,
			'trashed_posts'       => $trashed,
			'spam_trash_comments' => $spam_trash,
			'expired_transients'  => $expired_transients,
			'orphaned_postmeta'   => $orphaned_postmeta,
			'tables_count'        => $tables_count,
			'total_size_mb'       => round( $total_bytes / 1048576, 2 ),
			'overhead_mb'         => round( $overhead / 1048576, 2 ),
		);
	}

	/**
	 * Run selected database cleanup and OPTIMIZE TABLE operations.
	 *
	 * @param array $tasks Selected task keys.
	 * @return array
	 */
	public static function optimize_db( $tasks ) {
		global $wpdb;

		if ( ! is_array( $tasks ) ) {
			$tasks = array();
		}

		$results = array(
			'revisions_deleted'          => 0,
			'auto_drafts_deleted'        => 0,
			'trashed_posts_deleted'      => 0,
			'spam_trash_comments_deleted' => 0,
			'expired_transients_deleted' => 0,
			'orphaned_postmeta_deleted'  => 0,
			'tables_optimized'           => 0,
		);

		if ( ! empty( $tasks['revisions'] ) ) {
			$rev_ids = $wpdb->get_col( "SELECT ID FROM {$wpdb->posts} WHERE post_type = 'revision'" );
			if ( ! empty( $rev_ids ) ) {
				foreach ( $rev_ids as $rid ) {
					if ( wp_delete_post_revision( (int) $rid ) ) {
						$results['revisions_deleted']++;
					}
				}
			}
		}

		if ( ! empty( $tasks['auto_drafts'] ) ) {
			$results['auto_drafts_deleted'] = (int) $wpdb->query( "DELETE FROM {$wpdb->posts} WHERE post_status = 'auto-draft'" );
		}

		if ( ! empty( $tasks['trashed_posts'] ) ) {
			$trash_ids = $wpdb->get_col( "SELECT ID FROM {$wpdb->posts} WHERE post_status = 'trash'" );
			if ( ! empty( $trash_ids ) ) {
				foreach ( $trash_ids as $tid ) {
					if ( wp_delete_post( (int) $tid, true ) ) {
						$results['trashed_posts_deleted']++;
					}
				}
			}
		}

		if ( ! empty( $tasks['spam_trash_comments'] ) ) {
			$results['spam_trash_comments_deleted'] = (int) $wpdb->query( "DELETE FROM {$wpdb->comments} WHERE comment_approved IN ('spam', 'trash')" );
			$wpdb->query( "DELETE cm FROM {$wpdb->commentmeta} cm LEFT JOIN {$wpdb->comments} c ON c.comment_ID = cm.comment_id WHERE c.comment_ID IS NULL" );
		}

		if ( ! empty( $tasks['expired_transients'] ) ) {
			$now     = time();
			$expired = $wpdb->get_col(
				$wpdb->prepare(
					"SELECT option_name FROM {$wpdb->options}
					 WHERE (option_name LIKE '\_transient\_timeout\_%' OR option_name LIKE '\_site\_transient\_timeout\_%')
					   AND CAST(option_value AS UNSIGNED) > 0
					   AND CAST(option_value AS UNSIGNED) < %d",
					$now
				)
			);
			if ( is_array( $expired ) ) {
				foreach ( $expired as $timeout_key ) {
					$val_key = str_replace( array( '_transient_timeout_', '_site_transient_timeout_' ), array( '_transient_', '_site_transient_' ), $timeout_key );
					$wpdb->delete( $wpdb->options, array( 'option_name' => $timeout_key ) );
					$wpdb->delete( $wpdb->options, array( 'option_name' => $val_key ) );
					$results['expired_transients_deleted']++;
				}
			}
		}

		if ( ! empty( $tasks['orphaned_postmeta'] ) ) {
			$results['orphaned_postmeta_deleted'] = (int) $wpdb->query(
				"DELETE pm FROM {$wpdb->postmeta} pm
				 LEFT JOIN {$wpdb->posts} p ON p.ID = pm.post_id
				 WHERE p.ID IS NULL"
			);
		}

		if ( ! empty( $tasks['optimize_tables'] ) ) {
			$all_tables = $wpdb->get_col( 'SHOW TABLES' );
			if ( is_array( $all_tables ) ) {
				foreach ( $all_tables as $tbl ) {
					$wpdb->query( "OPTIMIZE TABLE `{$tbl}`" );
					$results['tables_optimized']++;
				}
			}
		}

		return array(
			'results' => $results,
			'stats'   => self::get_db_optimize_stats(),
		);
	}

	/**
	 * Safely inspect a flagged database row's content for the modal viewer.
	 *
	 * @param string $table Table name.
	 * @param int    $id    Row ID (or 0 for wp_options by option_name).
	 * @param string $title Row title / option_name / meta_id label.
	 * @return array|WP_Error
	 */
	public static function inspect_db_row( $table, $id, $title = '' ) {
		global $wpdb;

		$table      = sanitize_text_field( (string) $table );
		$all_tables = $wpdb->get_col( 'SHOW TABLES' );
		if ( ! is_array( $all_tables ) || ! in_array( $table, $all_tables, true ) ) {
			return new WP_Error( 'vss_invalid_table', __( 'Invalid database table.', 'vss-security-scan' ) );
		}

		$content = '';
		if ( $table === $wpdb->posts ) {
			$content = (string) $wpdb->get_var( $wpdb->prepare( "SELECT post_content FROM `{$table}` WHERE ID = %d", (int) $id ) );
		} elseif ( $table === $wpdb->postmeta ) {
			$meta_id = (int) preg_replace( '/\D+/', '', (string) $title );
			$content = $meta_id > 0
				? (string) $wpdb->get_var( $wpdb->prepare( "SELECT meta_value FROM `{$table}` WHERE meta_id = %d", $meta_id ) )
				: '';
		} elseif ( $table === $wpdb->comments ) {
			$content = (string) $wpdb->get_var( $wpdb->prepare( "SELECT comment_content FROM `{$table}` WHERE comment_ID = %d", (int) $id ) );
		} elseif ( $table === $wpdb->options ) {
			$content = (string) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM `{$table}` WHERE option_name = %s", (string) $title ) );
		} elseif ( $table === $wpdb->prefix . 'snippets' || $table === $wpdb->prefix . 'wpcb_snippets' ) {
			$content = (string) $wpdb->get_var( $wpdb->prepare( "SELECT code FROM `{$table}` WHERE id = %d", (int) $id ) );
		} elseif ( $table === $wpdb->prefix . 'hfcm_scripts' ) {
			$content = (string) $wpdb->get_var( $wpdb->prepare( "SELECT snippet FROM `{$table}` WHERE id = %d", (int) $id ) );
		} else {
			$cols = $wpdb->get_results( "SHOW COLUMNS FROM `{$table}`", ARRAY_A );
			if ( is_array( $cols ) && ! empty( $cols ) ) {
				$pk = $cols[0]['Field'];
				foreach ( $cols as $c ) {
					if ( isset( $c['Key'] ) && $c['Key'] === 'PRI' ) {
						$pk = $c['Field'];
						break;
					}
				}
				$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM `{$table}` WHERE `{$pk}` = %s LIMIT 1", (string) $id ), ARRAY_A );
				if ( is_array( $row ) ) {
					$content = wp_json_encode( $row, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
				}
			}
		}

		$truncated = false;
		if ( strlen( $content ) > 65536 ) {
			$content   = substr( $content, 0, 65536 );
			$truncated = true;
		}

		return array(
			'content'   => $content,
			'truncated' => $truncated,
		);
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
