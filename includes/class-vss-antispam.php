<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Runtime Anti-Spam protection for WordPress comments, pingbacks, and registration.
 */
class VSS_AntiSpam {

	const OPTION_BLOCKED_COUNT = 'vss_antispam_blocked_count';
	const HONEYPOT_FIELD       = 'vss_hp_website';
	const TIMESTAMP_FIELD      = 'vss_ts_token';
	const MIN_SUBMIT_SECONDS   = 2;

	/**
	 * Static flag used when antispam_action is 'spam' (mark as spam instead of 403 block).
	 *
	 * @var string|null
	 */
	private static $spam_reason = null;

	/**
	 * Initialize anti-spam hooks based on current settings.
	 */
	public static function init() {
		$s = VSS_Hardening::get_settings();

		// Option A: Disable comments site-wide.
		if ( ! empty( $s['antispam_disable_comments'] ) ) {
			add_filter( 'comments_open', '__return_false', 20, 2 );
			add_filter( 'pings_open', '__return_false', 20, 2 );
			add_filter( 'comments_array', '__return_empty_array', 10, 2 );
			add_action( 'init', array( __CLASS__, 'block_comment_post_endpoint' ), 1 );
			add_filter( 'rest_endpoints', array( __CLASS__, 'disable_rest_comments' ) );
			add_action( 'admin_menu', array( __CLASS__, 'remove_comments_admin_menu' ) );
			add_action( 'wp_before_admin_bar_render', array( __CLASS__, 'remove_comments_admin_bar' ) );
			return;
		}

		// Option B: Comment Anti-Spam Protection.
		if ( ! empty( $s['antispam_comments'] ) ) {
			if ( ! empty( $s['antispam_disable_pingbacks'] ) ) {
				add_filter( 'pings_open', '__return_false', 20, 2 );
				add_filter( 'wp_headers', array( 'VSS_Hardening', 'remove_x_pingback_header' ) );
				add_filter( 'xmlrpc_methods', array( __CLASS__, 'disable_pingback_xmlrpc' ) );
			}

			if ( ! empty( $s['antispam_remove_comment_url'] ) ) {
				add_filter( 'comment_form_default_fields', array( __CLASS__, 'remove_url_field' ) );
			}

			if ( ! empty( $s['antispam_block_rest_comments'] ) ) {
				add_filter( 'rest_pre_insert_comment', array( __CLASS__, 'block_unauthenticated_rest_comment' ), 10, 2 );
			}

			add_action( 'comment_form_after_fields', array( __CLASS__, 'render_antispam_fields' ) );
			add_action( 'comment_form_logged_in_after', array( __CLASS__, 'render_antispam_fields' ) );

			if ( ! empty( $s['antispam_comment_captcha'] ) && self::is_captcha_configured( $s ) ) {
				add_action( 'wp_enqueue_scripts', array( __CLASS__, 'enqueue_comment_captcha' ) );
				add_action( 'comment_form_after_fields', array( __CLASS__, 'render_comment_captcha' ) );
			}

			add_filter( 'preprocess_comment', array( __CLASS__, 'inspect_comment' ), 5 );
			add_filter( 'pre_comment_approved', array( __CLASS__, 'maybe_mark_spam' ), 99, 2 );
		}

		// Option C: User Registration Anti-Spam.
		if ( ! empty( $s['antispam_registration'] ) ) {
			add_action( 'register_form', array( __CLASS__, 'render_registration_fields' ) );
			add_filter( 'registration_errors', array( __CLASS__, 'verify_registration' ), 10, 3 );
			if ( self::is_captcha_configured( $s ) ) {
				add_action( 'login_enqueue_scripts', array( 'VSS_Hardening', 'enqueue_login_captcha' ) );
			}
		}
	}

	/**
	 * Get total blocked spam count.
	 *
	 * @return int
	 */
	public static function get_blocked_count() {
		return (int) get_option( self::OPTION_BLOCKED_COUNT, 0 );
	}

	/**
	 * Increment blocked spam counter.
	 */
	private static function increment_blocked_count() {
		$count = self::get_blocked_count() + 1;
		update_option( self::OPTION_BLOCKED_COUNT, $count, false );
	}

	/**
	 * Check whether CAPTCHA provider & keys are configured in Hardening settings.
	 *
	 * @param array $s Settings array.
	 * @return bool
	 */
	private static function is_captcha_configured( $s ) {
		return ! empty( $s['login_captcha_provider'] )
			&& $s['login_captcha_provider'] !== 'none'
			&& ! empty( $s['login_captcha_site_key'] )
			&& ! empty( $s['login_captcha_secret_key'] );
	}

	/* =========================================================================
	 * Disable Comments Site-Wide
	 * ========================================================================= */

	public static function block_comment_post_endpoint() {
		if ( isset( $_SERVER['SCRIPT_FILENAME'] ) && basename( sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) ) ) === 'wp-comments-post.php' ) {
			status_header( 403 );
			exit( 'Comments are disabled on this site.' );
		}
	}

	public static function disable_rest_comments( $endpoints ) {
		unset( $endpoints['/wp/v2/comments'] );
		unset( $endpoints['/wp/v2/comments/(?P<id>[\d]+)'] );
		return $endpoints;
	}

	public static function remove_comments_admin_menu() {
		remove_menu_page( 'edit-comments.php' );
	}

	public static function remove_comments_admin_bar() {
		global $wp_admin_bar;
		if ( is_object( $wp_admin_bar ) ) {
			$wp_admin_bar->remove_menu( 'comments' );
		}
	}

	/* =========================================================================
	 * Pingback & URL Field Removal
	 * ========================================================================= */

	public static function disable_pingback_xmlrpc( $methods ) {
		unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		return $methods;
	}

	public static function remove_url_field( $fields ) {
		unset( $fields['url'] );
		return $fields;
	}

	/**
	 * Block unauthenticated comment creation via REST API (/wp/v2/comments).
	 *
	 * @param array|WP_Error  $prepared_comment Prepared comment data.
	 * @param WP_REST_Request $request          REST request.
	 * @return array|WP_Error
	 */
	public static function block_unauthenticated_rest_comment( $prepared_comment, $request ) {
		if ( ! is_user_logged_in() ) {
			self::increment_blocked_count();
			$s = VSS_Hardening::get_settings();
			if ( ! empty( $s['enable_activity_log'] ) ) {
				VSS_Hardening::record_event( 'spam_blocked', 'Blocked unauthenticated REST API comment attempt' );
			}
			return new WP_Error(
				'vss_rest_comments_disabled',
				__( 'Unauthenticated comments via REST API are disabled.', 'vss-security-scan' ),
				array( 'status' => 403 )
			);
		}
		return $prepared_comment;
	}

	/* =========================================================================
	 * Honeypot, Time-Trap & CAPTCHA on Comment Form
	 * ========================================================================= */

	/**
	 * Build signed timestamp token for comment/registration form.
	 *
	 * @param int $context_id Post ID (0 for registration).
	 * @return string
	 */
	private static function make_timestamp_token( $context_id = 0 ) {
		$ts  = time();
		$sig = wp_hash( $ts . '|' . (int) $context_id );
		return $ts . '.' . $sig;
	}

	/**
	 * Verify timestamp token. Returns true if valid and >= MIN_SUBMIT_SECONDS old.
	 *
	 * @param string $token      Token string.
	 * @param int    $context_id Post ID (0 for registration).
	 * @return string|true True on success, or reason string on failure.
	 */
	private static function verify_timestamp_token( $token, $context_id = 0 ) {
		if ( ! is_string( $token ) || strpos( $token, '.' ) === false ) {
			return 'Missing or malformed anti-spam token';
		}
		list( $ts_raw, $sig ) = explode( '.', $token, 2 );
		$ts = (int) $ts_raw;
		if ( $ts <= 0 || ! hash_equals( wp_hash( $ts . '|' . (int) $context_id ), $sig ) ) {
			return 'Invalid anti-spam token signature';
		}
		$elapsed = time() - $ts;
		if ( $elapsed < self::MIN_SUBMIT_SECONDS ) {
			return 'Form submitted too quickly (' . $elapsed . 's)';
		}
		return true;
	}

	public static function render_antispam_fields() {
		$post_id = get_the_ID() ? (int) get_the_ID() : 0;
		$token   = self::make_timestamp_token( $post_id );
		echo '<p class="vss-hp-wrap" style="position:absolute;left:-9999px;top:-9999px;height:0;width:0;overflow:hidden;" aria-hidden="true">';
		echo '<label for="' . esc_attr( self::HONEYPOT_FIELD ) . '">' . esc_html__( 'Leave this field empty', 'vss-security-scan' ) . '</label>';
		echo '<input type="text" name="' . esc_attr( self::HONEYPOT_FIELD ) . '" id="' . esc_attr( self::HONEYPOT_FIELD ) . '" value="" tabindex="-1" autocomplete="off" />';
		echo '<input type="hidden" name="' . esc_attr( self::TIMESTAMP_FIELD ) . '" value="' . esc_attr( $token ) . '" />';
		echo '</p>';
	}

	public static function enqueue_comment_captcha() {
		if ( is_singular() && comments_open() && ! is_user_logged_in() ) {
			VSS_Hardening::enqueue_login_captcha();
		}
	}

	public static function render_comment_captcha() {
		if ( ! is_user_logged_in() ) {
			VSS_Hardening::render_login_captcha();
		}
	}

	/* =========================================================================
	 * Comment Inspection
	 * ========================================================================= */

	/**
	 * Built-in spam keyword/domain patterns (gambling, pharma, common bot URLs).
	 *
	 * @return array
	 */
	private static function get_default_spam_patterns() {
		return array(
			'casino',
			'sportsbook',
			'betting',
			'jackpot',
			'slot88',
			'gacor',
			'poker',
			'togel',
			'baccarat',
			'judi',
			'ibet789',
			'diwatacasino',
			'betisrealbetis',
			'playtimegcash',
			'gcash',
			'viagra',
			'cialis',
			'levitra',
			'imglink.cc',
			'crypto-airdrop',
			'whatsapp.com/channel',
			't.me/',
		);
	}

	/**
	 * Inspect incoming comment before DB insertion.
	 *
	 * @param array $commentdata Comment data.
	 * @return array
	 */
	public static function inspect_comment( $commentdata ) {
		self::$spam_reason = null;

		// Do not interfere with admins/moderators or WP-CLI/Cron.
		if ( ( is_user_logged_in() && current_user_can( 'moderate_comments' ) ) || wp_doing_cron() ) {
			return $commentdata;
		}

		$s       = VSS_Hardening::get_settings();
		$post_id = isset( $commentdata['comment_post_ID'] ) ? (int) $commentdata['comment_post_ID'] : 0;
		$type    = isset( $commentdata['comment_type'] ) ? (string) $commentdata['comment_type'] : '';
		$author  = isset( $commentdata['comment_author'] ) ? (string) $commentdata['comment_author'] : '';
		$email   = isset( $commentdata['comment_author_email'] ) ? (string) $commentdata['comment_author_email'] : '';
		$url     = isset( $commentdata['comment_author_url'] ) ? (string) $commentdata['comment_author_url'] : '';
		$content = isset( $commentdata['comment_content'] ) ? (string) $commentdata['comment_content'] : '';

		// 1. Pingback / Trackback block.
		if ( ! empty( $s['antispam_disable_pingbacks'] ) && in_array( $type, array( 'pingback', 'trackback' ), true ) ) {
			return self::handle_spam( $commentdata, 'Pingback/Trackback disabled' );
		}

		// Skip form-specific checks for non-standard comment types (e.g., WooCommerce order notes).
		if ( $type !== '' && $type !== 'comment' ) {
			return $commentdata;
		}

		// 2. Honeypot check.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$hp = isset( $_POST[ self::HONEYPOT_FIELD ] ) ? trim( (string) wp_unslash( $_POST[ self::HONEYPOT_FIELD ] ) ) : '';
		if ( $hp !== '' ) {
			return self::handle_spam( $commentdata, 'Honeypot field filled' );
		}

		// 3. Author URL submitted even though Website field was removed.
		if ( ! empty( $s['antispam_remove_comment_url'] ) && $url !== '' && ! is_user_logged_in() ) {
			return self::handle_spam( $commentdata, 'Hidden author URL submitted' );
		}

		// 4. Timestamp / Speed check on wp-comments-post.php.
		$is_comments_post = isset( $_SERVER['SCRIPT_FILENAME'] ) && basename( sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) ) ) === 'wp-comments-post.php';
		if ( $is_comments_post && ! is_user_logged_in() ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing
			$token = isset( $_POST[ self::TIMESTAMP_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::TIMESTAMP_FIELD ] ) ) : '';
			$ts_ok = self::verify_timestamp_token( $token, $post_id );
			if ( $ts_ok !== true ) {
				return self::handle_spam( $commentdata, $ts_ok );
			}
		}

		// 5. Rate limit per IP (max 3 comments per 5 minutes).
		if ( ! empty( $s['antispam_rate_limit'] ) ) {
			$ip  = VSS_Hardening::get_client_ip();
			$key = 'vss_cs_' . md5( $ip );
			$cnt = (int) get_transient( $key );
			if ( $cnt >= 3 ) {
				return self::handle_spam( $commentdata, 'Comment rate limit exceeded' );
			}
			set_transient( $key, $cnt + 1, 5 * MINUTE_IN_SECONDS );
		}

		// 6. Link count check.
		$max_links = isset( $s['antispam_max_links'] ) ? (int) $s['antispam_max_links'] : 1;
		if ( $max_links >= 0 ) {
			preg_match_all( '/(?:https?:\/\/|www\.)[^\s<>"\']+/i', $content, $matches );
			$link_count = isset( $matches[0] ) ? count( $matches[0] ) : 0;
			if ( $link_count > $max_links ) {
				return self::handle_spam( $commentdata, sprintf( 'Too many links (%d > %d)', $link_count, $max_links ) );
			}
		}

		// 7. Keyword & domain pattern filter.
		if ( ! empty( $s['antispam_block_keywords'] ) ) {
			$haystack = strtolower( $author . ' ' . $email . ' ' . $url . ' ' . $content );
			$patterns = self::get_default_spam_patterns();

			if ( ! empty( $s['antispam_custom_keywords'] ) ) {
				$custom = preg_split( '/[\r\n,]+/', (string) $s['antispam_custom_keywords'] );
				foreach ( (array) $custom as $kw ) {
					$kw = trim( strtolower( $kw ) );
					if ( $kw !== '' ) {
						$patterns[] = $kw;
					}
				}
			}

			foreach ( $patterns as $pat ) {
				if ( strpos( $haystack, $pat ) !== false ) {
					return self::handle_spam( $commentdata, 'Spam keyword match: ' . $pat );
				}
			}
		}

		// 8. CAPTCHA verification on comment form.
		if ( ! empty( $s['antispam_comment_captcha'] ) && self::is_captcha_configured( $s ) && ! is_user_logged_in() && $is_comments_post ) {
			$cap_res = self::verify_captcha_token( $s );
			if ( is_wp_error( $cap_res ) ) {
				return self::handle_spam( $commentdata, 'CAPTCHA failed: ' . $cap_res->get_error_message(), true );
			}
		}

		return $commentdata;
	}

	/**
	 * Handle detected spam comment according to configured action ('block' or 'spam').
	 *
	 * @param array  $commentdata Comment data.
	 * @param string $reason      Detection reason.
	 * @param bool   $force_block Always reject with 403 (e.g. failed CAPTCHA).
	 * @return array
	 */
	private static function handle_spam( $commentdata, $reason, $force_block = false ) {
		$s      = VSS_Hardening::get_settings();
		$action = isset( $s['antispam_action'] ) ? $s['antispam_action'] : 'block';

		self::increment_blocked_count();

		if ( ! empty( $s['enable_activity_log'] ) ) {
			$author = isset( $commentdata['comment_author'] ) ? sanitize_text_field( $commentdata['comment_author'] ) : 'unknown';
			VSS_Hardening::record_event( 'spam_blocked', sprintf( 'Blocked comment spam from "%1$s" (%2$s)', $author, $reason ) );
		}

		if ( $force_block || $action === 'block' ) {
			wp_die(
				esc_html__( 'Your comment was blocked by anti-spam protection.', 'vss-security-scan' ),
				esc_html__( 'Comment Blocked', 'vss-security-scan' ),
				array(
					'response'  => 403,
					'back_link' => true,
				)
			);
		}

		self::$spam_reason = $reason;
		return $commentdata;
	}

	/**
	 * Mark comment as 'spam' when antispam_action is set to 'spam'.
	 *
	 * @param int|string|WP_Error $approved    Approval status.
	 * @param array               $commentdata Comment data.
	 * @return int|string|WP_Error
	 */
	public static function maybe_mark_spam( $approved, $commentdata ) {
		if ( self::$spam_reason !== null ) {
			self::$spam_reason = null;
			return 'spam';
		}
		return $approved;
	}

	/* =========================================================================
	 * Registration Anti-Spam
	 * ========================================================================= */

	public static function render_registration_fields() {
		$token = self::make_timestamp_token( 0 );
		echo '<p style="position:absolute;left:-9999px;top:-9999px;height:0;width:0;overflow:hidden;" aria-hidden="true">';
		echo '<label for="' . esc_attr( self::HONEYPOT_FIELD ) . '">' . esc_html__( 'Leave this field empty', 'vss-security-scan' ) . '</label>';
		echo '<input type="text" name="' . esc_attr( self::HONEYPOT_FIELD ) . '" id="' . esc_attr( self::HONEYPOT_FIELD ) . '" value="" tabindex="-1" autocomplete="off" />';
		echo '<input type="hidden" name="' . esc_attr( self::TIMESTAMP_FIELD ) . '" value="' . esc_attr( $token ) . '" />';
		echo '</p>';

		$s = VSS_Hardening::get_settings();
		if ( self::is_captcha_configured( $s ) ) {
			VSS_Hardening::render_login_captcha();
		}
	}

	public static function verify_registration( $errors, $sanitized_user_login, $user_email ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$hp = isset( $_POST[ self::HONEYPOT_FIELD ] ) ? trim( (string) wp_unslash( $_POST[ self::HONEYPOT_FIELD ] ) ) : '';
		if ( $hp !== '' ) {
			self::increment_blocked_count();
			$errors->add( 'vss_spam_reg', __( 'Registration blocked by anti-spam protection.', 'vss-security-scan' ) );
			return $errors;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$token = isset( $_POST[ self::TIMESTAMP_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::TIMESTAMP_FIELD ] ) ) : '';
		$ts_ok = self::verify_timestamp_token( $token, 0 );
		if ( $ts_ok !== true ) {
			self::increment_blocked_count();
			$errors->add( 'vss_spam_reg_ts', __( 'Registration submitted too quickly or session expired. Please try again.', 'vss-security-scan' ) );
			return $errors;
		}

		$s = VSS_Hardening::get_settings();
		if ( self::is_captcha_configured( $s ) ) {
			$cap = self::verify_captcha_token( $s );
			if ( is_wp_error( $cap ) ) {
				self::increment_blocked_count();
				$errors->add( $cap->get_error_code(), $cap->get_error_message() );
			}
		}

		return $errors;
	}

	/**
	 * Shared Turnstile / reCAPTCHA verification helper.
	 *
	 * @param array $s Settings array.
	 * @return true|WP_Error
	 */
	private static function verify_captcha_token( $s ) {
		$provider = $s['login_captcha_provider'] ?? 'none';
		$secret   = $s['login_captcha_secret_key'] ?? '';

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( $provider === 'turnstile' ) {
			$token = isset( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';
			$url   = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
		} elseif ( $provider === 'recaptcha' ) {
			$token = isset( $_POST['g-recaptcha-response'] ) ? sanitize_text_field( wp_unslash( $_POST['g-recaptcha-response'] ) ) : '';
			$url   = 'https://www.google.com/recaptcha/api/siteverify';
		} else {
			return true;
		}

		if ( $token === '' ) {
			return new WP_Error( 'vss_captcha_missing', __( 'Please complete the security verification (CAPTCHA).', 'vss-security-scan' ) );
		}

		$ip  = VSS_Hardening::get_client_ip();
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

		return true;
	}
}
