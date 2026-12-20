<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class VSS_Quarantine {

	const OPTION_MANIFEST = 'vss_quarantine_manifest';

	/**
	 * Ensure quarantine directory exists and is locked down.
	 */
	public static function ensure_quarantine_dir() {
		if ( ! file_exists( VSS_QUARANTINE_DIR ) ) {
			wp_mkdir_p( VSS_QUARANTINE_DIR );
		}
		$htaccess = VSS_QUARANTINE_DIR . '/.htaccess';
		if ( ! file_exists( $htaccess ) ) {
			@file_put_contents( $htaccess, "Order deny,allow\nDeny from all\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n" );
		}
		$index = VSS_QUARANTINE_DIR . '/index.php';
		if ( ! file_exists( $index ) ) {
			@file_put_contents( $index, "<?php\n// Silence is golden.\n" );
		}
	}

	/**
	 * Validate that a relative path resolves strictly inside ABSPATH.
	 *
	 * @param string $rel_path Relative path from ABSPATH.
	 * @return string|WP_Error Normalized absolute path.
	 */
	public static function resolve_safe_path( $rel_path ) {
		$rel_path  = ltrim( wp_normalize_path( sanitize_text_field( $rel_path ) ), '/' );
		$root      = wp_normalize_path( realpath( ABSPATH ) );
		$candidate = wp_normalize_path( ABSPATH . $rel_path );
		$real      = realpath( $candidate );

		if ( ! $real ) {
			return new WP_Error( 'vss_not_found', __( 'File not found: ', 'vss-security-scan' ) . $rel_path );
		}
		$real_norm = wp_normalize_path( $real );
		if ( strpos( $real_norm, $root . '/' ) !== 0 ) {
			return new WP_Error( 'vss_invalid_path', __( 'Invalid file path.', 'vss-security-scan' ) );
		}
		return $real_norm;
	}

	/**
	 * Read file content safely for admin inspection (capped at 64 KB).
	 *
	 * @param string $rel_path Relative path from ABSPATH.
	 * @return array|WP_Error
	 */
	public static function inspect_file( $rel_path ) {
		$abs = self::resolve_safe_path( $rel_path );
		if ( is_wp_error( $abs ) ) {
			return $abs;
		}
		if ( ! is_readable( $abs ) ) {
			return new WP_Error( 'vss_unreadable', __( 'File is locked / unreadable (chmod 0000 / non-executable). Please inspect or quarantine via File Manager / SSH if needed.', 'vss-security-scan' ) );
		}
		$size    = (int) @filesize( $abs );
		$content = @file_get_contents( $abs, false, null, 0, 65536 );
		return array(
			'file'      => $rel_path,
			'size'      => $size,
			'truncated' => $size > 65536,
			'content'   => (string) $content,
		);
	}

	/**
	 * Move a suspicious file to the quarantine directory.
	 *
	 * @param string $rel_path Relative path from ABSPATH.
	 * @return array|WP_Error
	 */
	public static function quarantine_file( $rel_path ) {
		self::ensure_quarantine_dir();

		$abs = self::resolve_safe_path( $rel_path );
		if ( is_wp_error( $abs ) ) {
			return $abs;
		}

		$root_norm     = wp_normalize_path( realpath( ABSPATH ) );
		$resolved_rel  = strtolower( ltrim( str_replace( $root_norm, '', $abs ), '/' ) );
		$protected     = array( 'wp-config.php', 'index.php', '.htaccess' );
		if ( in_array( $resolved_rel, $protected, true ) ) {
			return new WP_Error( 'vss_protected_file', sprintf( __( 'Cannot directly quarantine core system file (%s). Please inspect and clean manually.', 'vss-security-scan' ), $rel_path ) );
		}

		$plugin_norm = wp_normalize_path( untrailingslashit( VSS_PLUGIN_DIR ) );
		$quar_norm   = wp_normalize_path( untrailingslashit( VSS_QUARANTINE_DIR ) );
		if ( strpos( $abs, $plugin_norm . '/' ) === 0 || strpos( $abs, $quar_norm . '/' ) === 0 ) {
			return new WP_Error( 'vss_protected_file', __( 'Cannot quarantine scanner or quarantine directory files.', 'vss-security-scan' ) );
		}

		$perms      = @fileperms( $abs );
		$perms_oct  = $perms ? sprintf( '%04o', $perms & 0777 ) : '0644';
		$id         = uniqid( 'q_', true );
		$dest_name  = $id . '_' . basename( $abs ) . '.quarantined';
		$dest_path  = wp_normalize_path( VSS_QUARANTINE_DIR . '/' . $dest_name );

		// If file was chmod 0000 by SiteGround, try making it writable/readable briefly to move it, or rename directly.
		if ( ! @rename( $abs, $dest_path ) ) {
			@chmod( $abs, 0644 );
			if ( ! @rename( $abs, $dest_path ) ) {
				return new WP_Error( 'vss_move_failed', __( 'Could not move file (check server directory permissions).', 'vss-security-scan' ) );
			}
		}
		@chmod( $dest_path, 0400 );

		$manifest = get_option( self::OPTION_MANIFEST, array() );
		if ( ! is_array( $manifest ) ) {
			$manifest = array();
		}
		$manifest[ $id ] = array(
			'id'             => $id,
			'original_rel'   => ltrim( wp_normalize_path( $rel_path ), '/' ),
			'quarantine_file'=> $dest_name,
			'original_perms' => $perms_oct,
			'quarantined_at' => gmdate( 'Y-m-d H:i:s' ),
		);
		update_option( self::OPTION_MANIFEST, $manifest, false );

		return $manifest[ $id ];
	}

	/**
	 * Restore a quarantined file back to its original location.
	 *
	 * @param string $id Quarantine item ID.
	 * @return true|WP_Error
	 */
	public static function restore_file( $id ) {
		$manifest = get_option( self::OPTION_MANIFEST, array() );
		if ( ! is_array( $manifest ) || empty( $manifest[ $id ] ) ) {
			return new WP_Error( 'vss_not_found', __( 'Quarantine item not found.', 'vss-security-scan' ) );
		}

		$item      = $manifest[ $id ];
		$src_path  = wp_normalize_path( VSS_QUARANTINE_DIR . '/' . $item['quarantine_file'] );
		$dest_path = wp_normalize_path( ABSPATH . $item['original_rel'] );

		if ( ! file_exists( $src_path ) ) {
			unset( $manifest[ $id ] );
			update_option( self::OPTION_MANIFEST, $manifest, false );
			return new WP_Error( 'vss_missing_qfile', __( 'Quarantined file no longer exists on disk.', 'vss-security-scan' ) );
		}

		wp_mkdir_p( dirname( $dest_path ) );
		@chmod( $src_path, 0644 );
		if ( ! @rename( $src_path, $dest_path ) ) {
			return new WP_Error( 'vss_restore_failed', __( 'Could not restore file to its original location.', 'vss-security-scan' ) );
		}

		$orig_perm = octdec( $item['original_perms'] );
		if ( $orig_perm > 0 ) {
			@chmod( $dest_path, $orig_perm );
		}

		unset( $manifest[ $id ] );
		update_option( self::OPTION_MANIFEST, $manifest, false );
		return true;
	}

	/**
	 * Permanently delete a quarantined file.
	 *
	 * @param string $id Quarantine item ID.
	 * @return true|WP_Error
	 */
	public static function delete_quarantined( $id ) {
		$manifest = get_option( self::OPTION_MANIFEST, array() );
		if ( ! is_array( $manifest ) || empty( $manifest[ $id ] ) ) {
			return new WP_Error( 'vss_not_found', __( 'Quarantine item not found.', 'vss-security-scan' ) );
		}

		$item     = $manifest[ $id ];
		$src_path = wp_normalize_path( VSS_QUARANTINE_DIR . '/' . $item['quarantine_file'] );
		if ( file_exists( $src_path ) ) {
			@chmod( $src_path, 0644 );
			if ( ! @unlink( $src_path ) ) {
				return new WP_Error( 'vss_delete_failed', __( 'Could not permanently delete file.', 'vss-security-scan' ) );
			}
		}

		unset( $manifest[ $id ] );
		update_option( self::OPTION_MANIFEST, $manifest, false );
		return true;
	}

	/**
	 * Get all quarantined items.
	 *
	 * @return array
	 */
	public static function get_all() {
		$manifest = get_option( self::OPTION_MANIFEST, array() );
		return is_array( $manifest ) ? array_values( $manifest ) : array();
	}
}
