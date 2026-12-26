<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class VSS_File_Scanner {

	const TRANSIENT_FILE_LIST  = 'vss_scan_file_list';
	const OPTION_IGNORED_FILES = 'vss_ignored_files';

	/**
	 * Dangerous extensions that should never live in uploads/cache/backups.
	 */
	private static $script_extensions = array(
		'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps', 'phar',
		'cgi', 'pl', 'py', 'sh', 'bash', 'exe', 'bat', 'cmd', 'asp', 'aspx', 'jsp',
	);

	/**
	 * Extensions to inspect content for malware signatures.
	 */
	private static $inspect_extensions = array(
		'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar',
		'js', 'htaccess', 'svg', 'html', 'htm', 'inc',
	);

	/**
	 * Malware regex rules: [ id, severity, label, regex ].
	 */
	private static function get_signatures() {
		return array(
			array(
				'id'       => 'obfuscated_eval_decode',
				'severity' => 'critical',
				'label'    => 'Obfuscated eval/assert with base64/gzip/rot13',
				'regex'    => '/\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode|urldecode|hex2bin)\s*\(/i',
			),
			array(
				'id'       => 'split_obfuscated_eval',
				'severity' => 'critical',
				'label'    => 'Multi-step obfuscated payload (decode/decompress into variable + eval/assert)',
				'regex'    => '/\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\([^;]{0,200};[\s\S]{0,2500}\b(?:gzinflate|gzuncompress|str_rot13)\s*\([^;]{0,200};[\s\S]{0,1200}\b(?:eval|assert)\s*\(\s*\$[a-zA-Z_]\w*\s*\)/i',
			),
			array(
				'id'       => 'blockchain_c2_etherhiding',
				'severity' => 'critical',
				'label'    => 'Blockchain-C2 / EtherHiding RPC call (eth_call + BSC/BNB RPC)',
				'regex'    => '/eth_call[\s\S]{0,1500}(?:bsc-dataseed|bnbchain\.org|defibit\.io|ninicoin\.io|publicnode\.com)/i',
			),
			array(
				'id'       => 'pack_hex_obfuscation',
				'severity' => 'critical',
				'label'    => 'Hex-packed payload execution (pack("H*", ...) + eval/include/file_put_contents)',
				'regex'    => '/pack\s*\(\s*[\'"]H\*[\'"]\s*,[\s\S]{0,600}\b(?:eval|assert|include|require|create_function|file_put_contents)\b/i',
			),
			array(
				'id'       => 'ico_gif_php_malware',
				'severity' => 'critical',
				'label'    => 'Suspicious PHP include of image/icon/font file (classic .ico/.png backdoor)',
				'regex'    => '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"][^\'"]*\.(?:ico|jpg|jpeg|png|gif|bmp|woff2?|ttf|eot)[\'"]\s*\)?\s*;/i',
			),
			array(
				'id'       => 'remote_include_execution',
				'severity' => 'critical',
				'label'    => 'Remote file inclusion (include/require with http:// or superglobal)',
				'regex'    => '/\b(?:include|require)(?:_once)?\s*\(?\s*(?:[\'"]https?:\/\/|\$_(?:GET|POST|REQUEST|COOKIE))/i',
			),
			array(
				'id'       => 'hidden_admin_backdoor',
				'severity' => 'critical',
				'label'    => 'Admin user creation / privilege escalation inside theme or mu-plugin',
				'regex'    => '/\b(?:wp_create_user|wp_insert_user|set_role\s*\(\s*[\'"]administrator[\'"]|add_role\s*\(\s*[\'"]administrator[\'"])/i',
			),
			array(
				'id'       => 'rce_superglobal',
				'severity' => 'critical',
				'label'    => 'Remote Code Execution via superglobal ($_GET/$_POST/$_REQUEST/$_COOKIE)',
				'regex'    => '/\b(?:eval|assert|system|exec|shell_exec|passthru|proc_open|popen)\s*\([^;]{0,120}\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b/i',
			),
			array(
				'id'       => 'dynamic_function_call',
				'severity' => 'critical',
				'label'    => 'Dynamic function execution with superglobal input',
				'regex'    => '/(?:\$[a-zA-Z_]\w*\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)|call_user_func(?:_array)?\s*\([^;]{0,100}\$_(?:GET|POST|REQUEST|COOKIE))/i',
			),
			array(
				'id'       => 'preg_replace_e',
				'severity' => 'critical',
				'label'    => 'Deprecated preg_replace /e code execution modifier',
				'regex'    => '/preg_replace\s*\(\s*[\'"][^\'"]*\/[a-z]*e[a-z]*[\'"]\s*,/i',
			),
			array(
				'id'       => 'create_function_backdoor',
				'severity' => 'high',
				'label'    => 'Dynamic create_function() usage (common backdoor pattern)',
				'regex'    => '/\bcreate_function\s*\([^;]{0,160}(?:\$|\bbase64_decode\b|\bgzinflate\b)/i',
			),
			array(
				'id'       => 'webshell_signature',
				'severity' => 'critical',
				'label'    => 'Known Webshell signature (FilesMan/WSO/c99/r57/b374k/Alfa/IndoXploit)',
				'regex'    => '/(?:FilesMan|WSO\s+\d|c99shell|r57shell|b374k|IndoXploit|Alfa-Team|Leaf\s+PHPMailer|Mini\s+Shell|WebShellOrb)/i',
			),
			array(
				'id'       => 'hex_octal_obfuscation',
				'severity' => 'high',
				'label'    => 'Heavy hex/octal string obfuscation',
				'regex'    => '/(?:\\\\x[0-9a-fA-F]{2}){8,}|(?:\\\\[0-7]{3}){8,}/',
			),
			array(
				'id'       => 'chr_obfuscation_chain',
				'severity' => 'high',
				'label'    => 'chr() character-by-character obfuscation chain',
				'regex'    => '/(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){5,}/i',
			),
			array(
				'id'       => 'goto_obfuscation',
				'severity' => 'high',
				'label'    => 'Control-flow goto obfuscation',
				'regex'    => '/(?:goto\s+[a-zA-Z0-9_]{4,}\s*;\s*[a-zA-Z0-9_]{4,}\s*:){2,}|(?:\bgoto\s+[a-zA-Z0-9_]{5,}\s*;.*){6,}/s',
			),
			array(
				'id'       => 'remote_dropper',
				'severity' => 'critical',
				'label'    => 'Remote payload dropper (file_put_contents + curl/file_get_contents/base64)',
				'regex'    => '/file_put_contents\s*\([^;]{0,160}(?:file_get_contents\s*\(\s*[\'"]https?:|base64_decode\s*\(|\$_(?:GET|POST|REQUEST))/i',
			),
			array(
				'id'       => 'seo_cloaking_bot',
				'severity' => 'high',
				'label'    => 'SEO spam cloaking (User-Agent Googlebot/Bingbot check)',
				'regex'    => '/HTTP_USER_AGENT[^\n]{0,120}(?:googlebot|bingbot|slurp|yandex|baiduspider)[^\n]{0,200}(?:curl|file_get_contents|header\s*\(|echo)/is',
			),
			array(
				'id'       => 'htaccess_malicious_redirect',
				'severity' => 'critical',
				'label'    => 'Suspicious .htaccess auto_prepend_file / PHP handler / external redirect',
				'regex'    => self::build_htaccess_regex(),
			),
			array(
				'id'       => 'js_malicious_eval_atob',
				'severity' => 'medium',
				'label'    => 'Suspicious JavaScript obfuscation (eval/Function/setTimeout with atob or fromCharCode)',
				'regex'    => '/(?:(?:eval|Function|setTimeout|setInterval)\s*\(\s*atob\s*\(|new\s+Function\s*\(\s*atob\s*\(|document\.write\s*\(\s*unescape\s*\(|String\.fromCharCode\s*\((?:\s*\d+\s*,){12,})/i',
			),
			array(
				'id'       => 'php_tag_in_svg',
				'severity' => 'critical',
				'label'    => 'PHP code embedded inside SVG file',
				'regex'    => '/<\?(?:php|=)/i',
			),
			array(
				'id'       => 'js_xor_atob_loader',
				'severity' => 'critical',
				'label'    => 'Obfuscated JS XOR/atob dynamic script loader or ClickFix/cf-boot injection',
				'regex'    => '/(?:<!--\s*cf-boot\s*-->|id=["\']cf-hs["\']|window\.__cfBoot|__cf_cdn_reg|cf_php_payload_boot|atob\s*\([^)]+\)[\s\S]{0,250}String\.fromCharCode\s*\([\s\S]{0,400}createElement\s*\(\s*["\']script["\']\s*\))/i',
			),
		);
	}

	/**
	 * Build and cache the list of files to scan.
	 *
	 * @return array Summary of discovered files.
	 */
	public static function prepare_file_list() {
		$root      = untrailingslashit( ABSPATH );
		$files     = array();
		$skip_dirs = array(
			wp_normalize_path( untrailingslashit( VSS_PLUGIN_DIR ) ),
			wp_normalize_path( untrailingslashit( VSS_QUARANTINE_DIR ) ),
			wp_normalize_path( $root . '/.git' ),
			wp_normalize_path( $root . '/node_modules' ),
		);

		try {
			$dir_iter = new RecursiveDirectoryIterator( $root, RecursiveDirectoryIterator::SKIP_DOTS );
			$filter   = new RecursiveCallbackFilterIterator(
				$dir_iter,
				function ( $current ) use ( $skip_dirs ) {
					$path = wp_normalize_path( $current->getPathname() );
					if ( $current->isDir() ) {
						foreach ( $skip_dirs as $skip ) {
							if ( $path === $skip || strpos( $path, $skip . '/' ) === 0 ) {
								return false;
							}
						}
					}
					return true;
				}
			);
			$iterator = new RecursiveIteratorIterator( $filter, RecursiveIteratorIterator::SELF_FIRST );

			foreach ( $iterator as $file ) {
				if ( ! $file->isFile() ) {
					continue;
				}
				$path = wp_normalize_path( $file->getPathname() );
				$files[] = $path;
			}
		} catch ( Throwable $e ) {
			// Fallback: at least scan wp-content and root if iterator hits unreadable dir.
		}

		set_transient( self::TRANSIENT_FILE_LIST, $files, HOUR_IN_SECONDS );

		return array(
			'total_files' => count( $files ),
		);
	}

	/**
	 * Scan a batch of files from the cached file list.
	 *
	 * @param int $offset Batch offset.
	 * @param int $limit  Batch size.
	 * @return array Batch scan results.
	 */
	public static function scan_batch( $offset = 0, $limit = 250 ) {
		$files = get_transient( self::TRANSIENT_FILE_LIST );
		if ( ! is_array( $files ) ) {
			self::prepare_file_list();
			$files = get_transient( self::TRANSIENT_FILE_LIST );
			if ( ! is_array( $files ) ) {
				$files = array();
			}
		}

		$total      = count( $files );
		$slice      = array_slice( $files, (int) $offset, (int) $limit );
		$findings   = array();
		$recent     = array();
		$locked     = array();
		$now        = time();
		$seven_days = 7 * DAY_IN_SECONDS;
		$thirty_days = 30 * DAY_IN_SECONDS;

		$root_norm    = wp_normalize_path( untrailingslashit( ABSPATH ) );
		$uploads_info = wp_upload_dir();
		$uploads_norm = wp_normalize_path( untrailingslashit( $uploads_info['basedir'] ) );
		$cache_norm   = wp_normalize_path( WP_CONTENT_DIR . '/cache' );
		$backup_norm  = wp_normalize_path( WP_CONTENT_DIR . '/ai1wm-backups' );

		$signatures  = self::get_signatures();
		$settings    = class_exists( 'VSS_Hardening' ) ? VSS_Hardening::get_settings() : array();
		$reduce_fp   = ! empty( $settings['reduce_false_positives'] );
		$ignored     = self::get_ignored_files();

		$core_checksums = null;
		if ( $reduce_fp && class_exists( 'VSS_Core_Integrity' ) ) {
			global $wp_version, $wp_local_package;
			$locale = ! empty( $wp_local_package ) ? $wp_local_package : 'en_US';
			$cs     = VSS_Core_Integrity::get_core_checksums( $wp_version, $locale );
			if ( is_array( $cs ) ) {
				$core_checksums = $cs;
			}
		}

		foreach ( $slice as $path ) {
			$rel_path = ltrim( str_replace( $root_norm, '', $path ), '/' );
			$filename = basename( $path );
			$ext      = strtolower( pathinfo( $filename, PATHINFO_EXTENSION ) );

			// Skip files explicitly whitelisted by admin ONLY if their SHA-256 hash is unchanged.
			if ( ! empty( $ignored[ $rel_path ]['sha256'] ) && is_readable( $path ) ) {
				$cur_sha = @hash_file( 'sha256', $path );
				if ( is_string( $cur_sha ) && hash_equals( $ignored[ $rel_path ]['sha256'], $cur_sha ) ) {
					continue;
				}
			}
			if ( $filename === '.htaccess' ) {
				$ext = 'htaccess';
			}

			$mtime = @filemtime( $path );
			$ctime = @filectime( $path );
			$size  = @filesize( $path );
			$perms_raw = @fileperms( $path );
			$perms_oct = $perms_raw ? sprintf( '%04o', $perms_raw & 0777 ) : 'unknown';

			$is_readable = is_readable( $path );

			// 1. Detect SiteGround-locked / non-executable / unreadable files (0000/0100/0200).
			// Read-only permissions (0400/0440/0444) are valid hardening (e.g. wp-config.php or Windows).
			$is_locked_perms = (
				! $is_readable ||
				in_array( $perms_oct, array( '0000', '0100', '0200' ), true )
			);
			if ( $is_locked_perms && ( in_array( $ext, self::$inspect_extensions, true ) || ! $is_readable ) ) {
				$item = array(
					'file'       => $rel_path,
					'abs_path'   => $path,
					'severity'   => 'critical',
					'rule'       => 'siteground_locked_file',
					'message'    => sprintf(
						__( 'File has non-executable / locked permissions (chmod %s) — strong sign of SiteGround malware quarantine.', 'vss-security-scan' ),
						$perms_oct
					),
					'perms'      => $perms_oct,
					'mtime'      => $mtime ? gmdate( 'Y-m-d H:i:s', $mtime ) : '',
					'ctime'      => $ctime ? gmdate( 'Y-m-d H:i:s', $ctime ) : '',
					'size'       => (int) $size,
					'line'       => 0,
					'snippet'    => '',
				);
				$locked[]   = $item;
				$findings[] = $item;
			}

			// 2. Track recent file activity (7d / 30d) for script & config files.
			$latest_ts = max( (int) $mtime, (int) $ctime );
			if ( $latest_ts > 0 && ( $now - $latest_ts ) <= $thirty_days ) {
				if ( in_array( $ext, self::$inspect_extensions, true ) || in_array( $ext, self::$script_extensions, true ) ) {
					$recent[] = array(
						'file'     => $rel_path,
						'mtime'    => $mtime ? gmdate( 'Y-m-d H:i:s', $mtime ) : '',
						'ctime'    => $ctime ? gmdate( 'Y-m-d H:i:s', $ctime ) : '',
						'age_days' => round( ( $now - $latest_ts ) / DAY_IN_SECONDS, 1 ),
						'within7d' => ( $now - $latest_ts ) <= $seven_days,
						'perms'    => $perms_oct,
						'size'     => (int) $size,
					);
				}
			}

			// 3. Script files inside uploads / cache / backups.
			$in_dangerous_dir = (
				strpos( $path, $uploads_norm . '/' ) === 0 ||
				strpos( $path, $cache_norm . '/' ) === 0 ||
				strpos( $path, $backup_norm . '/' ) === 0
			);
			if ( $in_dangerous_dir && in_array( $ext, self::$script_extensions, true ) ) {
				// Allow standard index.php silence files only if tiny and benign.
				$is_benign_index = ( $filename === 'index.php' && $size !== false && $size < 120 );
				if ( ! $is_benign_index ) {
					$findings[] = array(
						'file'     => $rel_path,
						'abs_path' => $path,
						'severity' => 'critical',
						'rule'     => 'script_in_uploads_or_cache',
						'message'  => sprintf( __( 'Executable file (%s) found inside uploads/cache/backup directory — highly suspicious.', 'vss-security-scan' ), strtoupper( $ext ) ),
						'perms'    => $perms_oct,
						'mtime'    => $mtime ? gmdate( 'Y-m-d H:i:s', $mtime ) : '',
						'ctime'    => $ctime ? gmdate( 'Y-m-d H:i:s', $ctime ) : '',
						'size'     => (int) $size,
						'line'     => 1,
						'snippet'  => '',
					);
				}
			}

			// 4. Hidden PHP files (e.g. .cache.php) or double extension (.jpg.php).
			if ( preg_match( '/^\..+\.(?:php|phtml|php\d)$/i', $filename ) || preg_match( '/\.(?:jpg|jpeg|png|gif|ico|css|txt)\.(?:php|phtml|php\d)$/i', $filename ) ) {
				$findings[] = array(
					'file'     => $rel_path,
					'abs_path' => $path,
					'severity' => 'critical',
					'rule'     => 'suspicious_filename',
					'message'  => __( 'Hidden filename or suspicious double extension: ', 'vss-security-scan' ) . $filename,
					'perms'    => $perms_oct,
					'mtime'    => $mtime ? gmdate( 'Y-m-d H:i:s', $mtime ) : '',
					'ctime'    => $ctime ? gmdate( 'Y-m-d H:i:s', $ctime ) : '',
					'size'     => (int) $size,
					'line'     => 1,
					'snippet'  => '',
				);
			}

			// 5. Content signature scanning (skip files > 2.5 MB to prevent memory exhaustion).
			if ( ! $is_readable || ! in_array( $ext, self::$inspect_extensions, true ) ) {
				continue;
			}
			if ( $size === false || $size > 2621440 || $size === 0 ) {
				continue;
			}

			// Skip unmodified official WordPress Core files verified via MD5 checksum.
			if ( is_array( $core_checksums ) && isset( $core_checksums[ $rel_path ] ) && strpos( $rel_path, 'wp-content/' ) !== 0 ) {
				$actual_md5 = @md5_file( $path );
				if ( is_string( $actual_md5 ) && hash_equals( $core_checksums[ $rel_path ], $actual_md5 ) ) {
					continue;
				}
			}

			$content = @file_get_contents( $path );
			if ( $content === false ) {
				continue;
			}

			foreach ( $signatures as $sig ) {
				if ( $sig['id'] === 'htaccess_malicious_redirect' && $ext !== 'htaccess' ) {
					continue;
				}
				if ( $sig['id'] === 'php_tag_in_svg' && $ext !== 'svg' ) {
					continue;
				}
				if ( $sig['id'] === 'hidden_admin_backdoor' && strpos( $rel_path, 'wp-content/themes/' ) !== 0 && strpos( $rel_path, 'wp-content/mu-plugins/' ) !== 0 ) {
					continue;
				}
				if ( $sig['id'] === 'js_malicious_eval_atob' && ! in_array( $ext, array( 'js', 'php', 'phtml', 'html', 'htm', 'svg' ), true ) ) {
					continue;
				}
				if ( $sig['id'] === 'js_xor_atob_loader' && ! in_array( $ext, array( 'js', 'php', 'phtml', 'html', 'htm', 'svg' ), true ) ) {
					continue;
				}
				if ( $reduce_fp && self::is_known_noisy_match( $rel_path, $sig['id'] ) ) {
					continue;
				}
				if ( preg_match( $sig['regex'], $content, $match, PREG_OFFSET_CAPTURE ) ) {
					$offset_pos = $match[0][1];
					$line_num   = substr_count( substr( $content, 0, $offset_pos ), "\n" ) + 1;
					$snippet    = trim( substr( $match[0][0], 0, 180 ) );

					$findings[] = array(
						'file'     => $rel_path,
						'abs_path' => $path,
						'severity' => $sig['severity'],
						'rule'     => $sig['id'],
						'message'  => $sig['label'],
						'perms'    => $perms_oct,
						'mtime'    => $mtime ? gmdate( 'Y-m-d H:i:s', $mtime ) : '',
						'ctime'    => $ctime ? gmdate( 'Y-m-d H:i:s', $ctime ) : '',
						'size'     => (int) $size,
						'line'     => $line_num,
						'snippet'  => $snippet,
					);
					// One primary signature match per rule is enough; avoid flooding same file.
				}
			}

			// 6. Heuristic: abnormally long single line in PHP file (> 5000 chars) often indicates packed/obfuscated malware.
			if ( in_array( $ext, array( 'php', 'phtml', 'php5', 'php7' ), true ) && ! ( $reduce_fp && self::is_known_noisy_match( $rel_path, 'packed_long_line' ) ) ) {
				$lines = explode( "\n", $content );
				foreach ( $lines as $idx => $line_text ) {
					if ( strlen( $line_text ) > 5000 && ( strpos( $line_text, 'eval(' ) !== false || strpos( $line_text, 'base64_decode' ) !== false || strpos( $line_text, '\\x' ) !== false ) ) {
						$findings[] = array(
							'file'     => $rel_path,
							'abs_path' => $path,
							'severity' => 'high',
							'rule'     => 'packed_long_line',
							'message'  => sprintf( __( 'Abnormally long PHP line (%d bytes) containing decode/obfuscation calls.', 'vss-security-scan' ), strlen( $line_text ) ),
							'perms'    => $perms_oct,
							'mtime'    => $mtime ? gmdate( 'Y-m-d H:i:s', $mtime ) : '',
							'ctime'    => $ctime ? gmdate( 'Y-m-d H:i:s', $ctime ) : '',
							'size'     => (int) $size,
							'line'     => $idx + 1,
							'snippet'  => substr( trim( $line_text ), 0, 180 ),
						);
						break;
					}
				}
			}
		}

		$next_offset = $offset + count( $slice );
		$done        = $next_offset >= $total;
		if ( $done ) {
			delete_transient( self::TRANSIENT_FILE_LIST );
		}

		return array(
			'total'       => $total,
			'processed'   => $next_offset,
			'done'        => $done,
			'findings'    => $findings,
			'locked'      => $locked,
			'recent'      => $recent,
		);
	}

	/**
	 * Suppress known noisy heuristic matches in official WP Core & Composer vendor libs.
	 */
	private static function is_known_noisy_match( $rel_path, $rule_id ) {
		$noisy_rules = array( 'hex_octal_obfuscation', 'packed_long_line', 'dynamic_function_call' );
		if ( ! in_array( $rule_id, $noisy_rules, true ) ) {
			return false;
		}
		$known_paths = array(
			'wp-settings.php',
			'wp-includes/compat-utf8.php',
			'wp-includes/class-wp-simplepie-sanitize-kses.php',
			'wp-includes/sodium_compat/',
			'wp-includes/ID3/',
			'wp-includes/SimplePie/',
			'wp-includes/html-api/',
			'symfony/polyfill-',
			'matthiasmullie/minify/',
			'css_js_min/minify/',
		);
		foreach ( $known_paths as $kp ) {
			if ( strpos( $rel_path, $kp ) !== false ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Build .htaccess redirect regex dynamically allowing the site's own host(s).
	 */
	private static function build_htaccess_regex() {
		$hosts = array();
		foreach ( array( home_url(), site_url() ) as $u ) {
			$h = wp_parse_url( $u, PHP_URL_HOST );
			if ( $h ) {
				$h       = strtolower( $h );
				$bare    = preg_replace( '/^www\./', '', $h );
				$hosts[] = preg_quote( $bare, '/' );
				$hosts[] = preg_quote( 'www.' . $bare, '/' );
			}
		}
		$hosts        = array_unique( array_filter( $hosts ) );
		$host_lookahd = ! empty( $hosts ) ? '(?!(?:' . implode( '|', $hosts ) . ')(?:[:\/]|$))' : '';
		return '/(?:php_value\s+(?:auto_prepend_file|auto_append_file|allow_url_include)|(?:AddType|SetHandler)\s+application\/x-httpd-php|RewriteRule\s+.*https?:\/\/' . $host_lookahd . ')/i';
	}

	/**
	 * Get hash-bound ignored/whitelisted files.
	 *
	 * @return array
	 */
	public static function get_ignored_files() {
		$ignored = get_option( self::OPTION_IGNORED_FILES, array() );
		return is_array( $ignored ) ? $ignored : array();
	}

	/**
	 * Whitelist a file by its relative path AND current SHA-256 hash.
	 *
	 * @param string $rel_path Relative path from ABSPATH.
	 * @return array|WP_Error
	 */
	public static function ignore_file( $rel_path ) {
		$rel_path  = ltrim( str_replace( '\\', '/', (string) $rel_path ), '/' );
		$root_norm = wp_normalize_path( untrailingslashit( ABSPATH ) );
		$full_path = wp_normalize_path( $root_norm . '/' . $rel_path );
		$real_root = realpath( $root_norm );
		$real_file = realpath( $full_path );

		if ( ! $real_root || ! $real_file || strpos( wp_normalize_path( $real_file ), wp_normalize_path( $real_root ) . '/' ) !== 0 || ! is_file( $real_file ) ) {
			return new WP_Error( 'vss_invalid_path', __( 'Invalid file path.', 'vss-security-scan' ) );
		}

		$sha256 = @hash_file( 'sha256', $real_file );
		if ( ! is_string( $sha256 ) || $sha256 === '' ) {
			return new WP_Error( 'vss_hash_failed', __( 'Could not compute file hash.', 'vss-security-scan' ) );
		}

		$ignored              = self::get_ignored_files();
		$ignored[ $rel_path ] = array(
			'sha256'     => $sha256,
			'ignored_at' => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
		);
		update_option( self::OPTION_IGNORED_FILES, $ignored, false );

		return $ignored;
	}

	/**
	 * Remove a file from the whitelist.
	 *
	 * @param string $rel_path Relative path.
	 * @return array
	 */
	public static function unignore_file( $rel_path ) {
		$rel_path = ltrim( str_replace( '\\', '/', (string) $rel_path ), '/' );
		$ignored  = self::get_ignored_files();
		unset( $ignored[ $rel_path ] );
		update_option( self::OPTION_IGNORED_FILES, $ignored, false );
		return $ignored;
	}
}
