<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class VSS_Core_Integrity {

	/**
	 * Run full WordPress core, drop-in, mu-plugin, and config integrity checks.
	 *
	 * @return array
	 */
	public static function run() {
		global $wp_version, $wp_local_package;

		$locale   = ! empty( $wp_local_package ) ? $wp_local_package : 'en_US';
		$checksums = self::get_core_checksums( $wp_version, $locale );

		$modified_core = array();
		$unknown_core  = array();
		$missing_core  = array();
		$dropins       = array();
		$mu_plugins    = array();
		$api_status    = 'ok';

		if ( is_wp_error( $checksums ) ) {
			$api_status = $checksums->get_error_message();
		} elseif ( is_array( $checksums ) ) {
			$root = untrailingslashit( ABSPATH );

			// 1. Verify official checksums (skip wp-content/).
			foreach ( $checksums as $rel_file => $expected_md5 ) {
				if ( strpos( $rel_file, 'wp-content/' ) === 0 ) {
					continue;
				}
				$full_path = $root . '/' . $rel_file;
				if ( ! file_exists( $full_path ) ) {
					$missing_core[] = $rel_file;
					continue;
				}
				if ( ! is_readable( $full_path ) ) {
					$modified_core[] = array(
						'file'   => $rel_file,
						'reason' => __( 'File is unreadable (possibly locked by SiteGround)', 'vss-security-scan' ),
					);
					continue;
				}
				$actual_md5 = @md5_file( $full_path );
				if ( $actual_md5 !== $expected_md5 ) {
					$modified_core[] = array(
						'file'   => $rel_file,
						'reason' => sprintf( __( 'MD5 checksum does not match official WordPress %s', 'vss-security-scan' ), $wp_version ),
					);
				}
			}

			// 2. Find unknown/rogue files inside wp-admin/ and wp-includes/.
			foreach ( array( 'wp-admin', 'wp-includes' ) as $core_dir ) {
				$dir_path = $root . '/' . $core_dir;
				if ( ! is_dir( $dir_path ) ) {
					continue;
				}
				try {
					$iter = new RecursiveIteratorIterator(
						new RecursiveDirectoryIterator( $dir_path, RecursiveDirectoryIterator::SKIP_DOTS )
					);
					foreach ( $iter as $file ) {
						if ( ! $file->isFile() ) {
							continue;
						}
						$rel = ltrim( str_replace( wp_normalize_path( $root ), '', wp_normalize_path( $file->getPathname() ) ), '/' );
						if ( ! isset( $checksums[ $rel ] ) ) {
							$unknown_core[] = array(
								'file'  => $rel,
								'mtime' => gmdate( 'Y-m-d H:i:s', (int) $file->getMTime() ),
								'size'  => (int) $file->getSize(),
							);
						}
					}
				} catch ( Exception $e ) {
					// Ignore unreadable subdirectories.
				}
			}
		}

		// 3. Inspect Drop-ins in wp-content/.
		$known_dropins = array(
			'advanced-cache.php',
			'db.php',
			'db-error.php',
			'install.php',
			'maintenance.php',
			'object-cache.php',
			'php-error.php',
			'fatal-error-handler.php',
			'sunrise.php',
			'blog-deleted.php',
			'blog-inactive.php',
			'blog-suspended.php',
		);
		foreach ( $known_dropins as $dropin ) {
			$path = WP_CONTENT_DIR . '/' . $dropin;
			if ( file_exists( $path ) ) {
				$dropins[] = array(
					'file'  => 'wp-content/' . $dropin,
					'mtime' => gmdate( 'Y-m-d H:i:s', (int) @filemtime( $path ) ),
					'size'  => (int) @filesize( $path ),
				);
			}
		}

		// 4. Inspect mu-plugins/.
		$mu_dir = defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
		if ( is_dir( $mu_dir ) ) {
			$items = @scandir( $mu_dir );
			if ( is_array( $items ) ) {
				foreach ( $items as $item ) {
					if ( $item === '.' || $item === '..' ) {
						continue;
					}
					$full = $mu_dir . '/' . $item;
					$mu_plugins[] = array(
						'file'  => 'wp-content/mu-plugins/' . $item,
						'type'  => is_dir( $full ) ? 'dir' : 'file',
						'mtime' => gmdate( 'Y-m-d H:i:s', (int) @filemtime( $full ) ),
						'size'  => is_file( $full ) ? (int) @filesize( $full ) : 0,
					);
				}
			}
		}

		return array(
			'wp_version'    => $wp_version,
			'locale'        => $locale,
			'api_status'    => $api_status,
			'modified_core' => $modified_core,
			'unknown_core'  => $unknown_core,
			'missing_core'  => $missing_core,
			'dropins'       => $dropins,
			'mu_plugins'    => $mu_plugins,
		);
	}

	/**
	 * Fetch and cache official WordPress checksums.
	 *
	 * @param string $version WP version.
	 * @param string $locale  Locale.
	 * @return array|WP_Error
	 */
	private static function get_core_checksums( $version, $locale ) {
		$cache_key = 'vss_checksums_' . md5( $version . '_' . $locale );
		$cached    = get_transient( $cache_key );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		$url      = add_query_arg(
			array(
				'version' => $version,
				'locale'  => $locale,
			),
			'https://api.wordpress.org/core/checksums/1.0/'
		);
		$response = wp_remote_get( $url, array( 'timeout' => 15 ) );

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( empty( $body['checksums'] ) || ! is_array( $body['checksums'] ) ) {
			return new WP_Error( 'vss_checksum_invalid', __( 'Could not fetch checksums from api.wordpress.org', 'vss-security-scan' ) );
		}

		set_transient( $cache_key, $body['checksums'], 12 * HOUR_IN_SECONDS );
		return $body['checksums'];
	}
}
