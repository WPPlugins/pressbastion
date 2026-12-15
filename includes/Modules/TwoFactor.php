<?php
/**
 * Two-factor login: a six-digit code from an authenticator app, asked for
 * after the password, with one-time recovery codes as the fallback.
 *
 * Locked out of your own site? Add this line to wp-config.php, sign in, then
 * remove it:
 *
 *     define( 'PRESSBASTION_DISABLE_TWO_FACTOR', true );
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Settings;
use PressBastion\Support\Crypto;
use PressBastion\Support\Ip;
use PressBastion\Support\Totp;
use WP_Error;
use WP_Session_Tokens;
use WP_User;
use WP_User_Query;

defined( 'ABSPATH' ) || exit;

class TwoFactor {

	const META          = '_pressbastion_2fa';
	const META_PENDING  = '_pressbastion_2fa_pending';
	const META_RECOVERY = '_pressbastion_2fa_recovery';

	const ACTION          = 'pressbastion_2fa';
	const PAGE            = 'pressbastion-2fa';
	const TOKEN_MINUTES   = 10;
	const TOKEN_ATTEMPTS  = 5;
	const USER_FAIL_LIMIT = 10;
	const USER_FAIL_MINS  = 15;
	const PENDING_MINUTES = 60;
	const RECOVERY_COUNT  = 10;
	const RECOVERY_CHARS  = 'abcdefghjkmnpqrstuvwxyz23456789';

	/** @var Settings */
	private $settings;

	/** @var ActivityLog */
	private $log;

	/** @var LoginProtection */
	private $login;

	public function __construct( Settings $settings, ActivityLog $log, LoginProtection $login ) {
		$this->settings = $settings;
		$this->log      = $log;
		$this->login    = $login;
	}

	// ---------------------------------------------------------------------
	// State
	// ---------------------------------------------------------------------

	public function overridden() {
		return defined( 'PRESSBASTION_DISABLE_TWO_FACTOR' ) && PRESSBASTION_DISABLE_TWO_FACTOR;
	}

	/**
	 * The stored record for a user, or an empty array.
	 */
	private function record( $user_id ) {
		$record = get_user_meta( (int) $user_id, self::META, true );
		return ( is_array( $record ) && ! empty( $record['secret'] ) ) ? $record : array();
	}

	public function is_enabled_for( $user_id ) {
		return array() !== $this->record( $user_id );
	}

	/**
	 * Roles that must use two-factor login.
	 *
	 * @return string[]
	 */
	public function required_roles() {
		$roles = (array) $this->settings->get( 'twofactor', 'required_roles', array() );
		return array_values( array_intersect( array_map( 'strval', $roles ), array_keys( wp_roles()->roles ) ) );
	}

	public function is_required_for( WP_User $user ) {
		return array() !== array_intersect( (array) $user->roles, $this->required_roles() );
	}

	/**
	 * Save the list of roles that must use two-factor login.
	 */
	public function set_required_roles( array $roles ) {
		$before = $this->required_roles();
		$after  = array_values( array_intersect( array_map( 'sanitize_key', $roles ), array_keys( wp_roles()->roles ) ) );
		sort( $before );
		sort( $after );
		if ( $before === $after ) {
			return;
		}
		$this->settings->set( 'twofactor', 'required_roles', $after );

		$removed = array_diff( $before, $after );
		$this->log->add(
			'twofactor_policy',
			$removed ? 'warning' : 'notice',
			array() === $after
				? __( 'Two-factor login is no longer required for any role.', 'pressbastion' )
				/* translators: %s: list of role names */
				: sprintf( __( 'Two-factor login is now required for: %s.', 'pressbastion' ), implode( ', ', $after ) ),
			get_current_user_id()
		);
	}

	/**
	 * What a person sees about their own account.
	 */
	public function status( WP_User $user ) {
		$record   = $this->record( $user->ID );
		$recovery = get_user_meta( $user->ID, self::META_RECOVERY, true );
		return array(
			'enabled'       => array() !== $record,
			'enabled_at'    => empty( $record['enabled_at'] ) ? '' : gmdate( 'Y-m-d\TH:i:s\Z', (int) $record['enabled_at'] ),
			'recovery_left' => ( is_array( $recovery ) && isset( $recovery['hashes'] ) ) ? count( (array) $recovery['hashes'] ) : 0,
			'required'      => $this->is_required_for( $user ),
			'readable'      => array() === $record || false !== Crypto::decrypt( $record['secret'] ),
			'overridden'    => $this->overridden(),
			'username'      => $user->user_login,
		);
	}

	// ---------------------------------------------------------------------
	// Setting up, turning off
	// ---------------------------------------------------------------------

	/**
	 * Begin set-up: make a secret and hold it until a code confirms it.
	 *
	 * @return array|WP_Error
	 */
	public function start( WP_User $user ) {
		if ( $this->is_enabled_for( $user->ID ) ) {
			return new WP_Error( 'pressbastion_2fa_on', __( 'Two-factor login is already on for this account.', 'pressbastion' ), array( 'status' => 409 ) );
		}
		$secret = Totp::generate_secret();
		update_user_meta(
			$user->ID,
			self::META_PENDING,
			array(
				'secret'  => Crypto::encrypt( $secret ),
				'created' => time(),
			)
		);
		return array(
			'secret' => $secret,
			'uri'    => Totp::uri( $secret, $user->user_login, wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES ) ),
		);
	}

	/**
	 * Finish set-up with a code from the app. Returns the recovery codes,
	 * which are shown once and never again.
	 *
	 * @return array|WP_Error
	 */
	public function confirm( WP_User $user, $code ) {
		if ( $this->is_enabled_for( $user->ID ) ) {
			return new WP_Error( 'pressbastion_2fa_on', __( 'Two-factor login is already on for this account.', 'pressbastion' ), array( 'status' => 409 ) );
		}
		$pending = get_user_meta( $user->ID, self::META_PENDING, true );
		$secret  = ( is_array( $pending ) && isset( $pending['secret'] ) ) ? Crypto::decrypt( $pending['secret'] ) : false;
		if ( false === $secret || (int) $pending['created'] < time() - self::PENDING_MINUTES * MINUTE_IN_SECONDS ) {
			delete_user_meta( $user->ID, self::META_PENDING );
			return new WP_Error( 'pressbastion_2fa_expired', __( 'Set-up timed out. Start again.', 'pressbastion' ), array( 'status' => 410 ) );
		}
		$step = Totp::verify( $secret, $code );
		if ( 0 === $step ) {
			return new WP_Error( 'pressbastion_2fa_code', __( 'That code is not right. Check the time on your phone is correct, then enter the newest code.', 'pressbastion' ), array( 'status' => 400 ) );
		}

		update_user_meta(
			$user->ID,
			self::META,
			array(
				'secret'     => Crypto::encrypt( $secret ),
				'enabled_at' => time(),
				'last_step'  => $step,
			)
		);
		delete_user_meta( $user->ID, self::META_PENDING );
		$codes = $this->new_recovery_codes( $user->ID );

		// Anyone else signed in to this account has not passed the new check.
		$token = function_exists( 'wp_get_session_token' ) ? wp_get_session_token() : '';
		if ( '' !== $token ) {
			WP_Session_Tokens::get_instance( $user->ID )->destroy_others( $token );
		}

		$this->log->add(
			'twofactor_enabled',
			'info',
			/* translators: %s: username */
			sprintf( __( 'Two-factor login switched on for %s.', 'pressbastion' ), $user->user_login ),
			$user->ID
		);

		return array( 'recovery_codes' => $codes );
	}

	/**
	 * Turn two-factor off for your own account. Needs a current code.
	 *
	 * @return true|WP_Error
	 */
	public function disable( WP_User $user, $code ) {
		if ( ! $this->is_enabled_for( $user->ID ) ) {
			return true;
		}
		$check = $this->verify_code( $user, $code );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$this->wipe( $user->ID );
		$this->log->add(
			'twofactor_disabled',
			$this->severity_for( $user ),
			/* translators: %s: username */
			sprintf( __( 'Two-factor login switched off for %s.', 'pressbastion' ), $user->user_login ),
			$user->ID
		);
		$this->tell_user( $user, __( 'Two-factor login was switched off', 'pressbastion' ), __( 'Two-factor login was switched off for your account. If this was not you, change your password now and tell the site owner.', 'pressbastion' ) );
		return true;
	}

	/**
	 * Replace the recovery codes. Needs a current code.
	 *
	 * @return array|WP_Error
	 */
	public function regenerate( WP_User $user, $code ) {
		if ( ! $this->is_enabled_for( $user->ID ) ) {
			return new WP_Error( 'pressbastion_2fa_off', __( 'Two-factor login is not on for this account.', 'pressbastion' ), array( 'status' => 409 ) );
		}
		$check = $this->verify_code( $user, $code );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$codes = $this->new_recovery_codes( $user->ID );
		$this->log->add(
			'twofactor_recovery',
			'notice',
			/* translators: %s: username */
			sprintf( __( 'New recovery codes made for %s.', 'pressbastion' ), $user->user_login ),
			$user->ID
		);
		return array( 'recovery_codes' => $codes );
	}

	/**
	 * An administrator removes two-factor from someone else's account, for
	 * example after a lost phone.
	 *
	 * @return true|WP_Error
	 */
	public function reset( $user_id ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return new WP_Error( 'pressbastion_unknown', __( 'Unknown user.', 'pressbastion' ), array( 'status' => 404 ) );
		}
		if ( get_current_user_id() === $user->ID ) {
			return new WP_Error( 'pressbastion_2fa_self', __( 'To turn two-factor off for your own account, use "Turn off" and enter a code.', 'pressbastion' ), array( 'status' => 400 ) );
		}
		if ( ! $this->is_enabled_for( $user->ID ) ) {
			return true;
		}
		$this->wipe( $user->ID );
		// They must sign in again, and set up afresh if their role needs it.
		WP_Session_Tokens::get_instance( $user->ID )->destroy_all();

		$this->log->add(
			'twofactor_reset',
			$this->severity_for( $user ),
			/* translators: %s: username */
			sprintf( __( 'Two-factor login reset for %s by an administrator.', 'pressbastion' ), $user->user_login ),
			get_current_user_id()
		);
		$this->tell_user( $user, __( 'Two-factor login was reset', 'pressbastion' ), __( 'An administrator reset two-factor login for your account. Sign in with your password and set it up again.', 'pressbastion' ) );
		return true;
	}

	private function wipe( $user_id ) {
		delete_user_meta( $user_id, self::META );
		delete_user_meta( $user_id, self::META_PENDING );
		delete_user_meta( $user_id, self::META_RECOVERY );
		delete_transient( 'pressbastion_2fa_fail_' . (int) $user_id );
	}

	/** Losing the second factor on an administrator account is worth an alert. */
	private function severity_for( WP_User $user ) {
		return in_array( 'administrator', (array) $user->roles, true ) ? 'warning' : 'notice';
	}

	private function tell_user( WP_User $user, $subject, $body ) {
		$site = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
		wp_mail( $user->user_email, sprintf( '[%s] %s', $site, $subject ), $body . "\n\n" . home_url( '/' ) . "\n" );
	}

	// ---------------------------------------------------------------------
	// Codes
	// ---------------------------------------------------------------------

	/**
	 * Make a fresh set of recovery codes. Only salted hashes are stored.
	 *
	 * @return string[] The codes, formatted for reading.
	 */
	private function new_recovery_codes( $user_id ) {
		$salt   = bin2hex( random_bytes( 16 ) );
		$max    = strlen( self::RECOVERY_CHARS ) - 1;
		$codes  = array();
		$hashes = array();
		for ( $i = 0; $i < self::RECOVERY_COUNT; $i++ ) {
			$raw = '';
			for ( $j = 0; $j < 16; $j++ ) {
				$raw .= self::RECOVERY_CHARS[ random_int( 0, $max ) ];
			}
			$codes[]  = implode( '-', str_split( $raw, 4 ) );
			$hashes[] = hash( 'sha256', $salt . $raw );
		}
		update_user_meta(
			$user_id,
			self::META_RECOVERY,
			array(
				'salt'   => $salt,
				'hashes' => $hashes,
			)
		);
		return $codes;
	}

	/**
	 * Check a typed code: six digits from the app, or a recovery code.
	 * A code works once. Repeated wrong codes pause checking for the account.
	 *
	 * @return string|WP_Error 'totp' or 'recovery' on success.
	 */
	public function verify_code( WP_User $user, $code ) {
		$record = $this->record( $user->ID );
		if ( array() === $record ) {
			return new WP_Error( 'pressbastion_2fa_off', __( 'Two-factor login is not on for this account.', 'pressbastion' ), array( 'status' => 409 ) );
		}

		$fail_key = 'pressbastion_2fa_fail_' . $user->ID;
		$fails    = get_transient( $fail_key );
		$fails    = is_array( $fails ) ? $fails : array(
			'n'     => 0,
			'until' => time() + self::USER_FAIL_MINS * MINUTE_IN_SECONDS,
		);
		if ( $fails['n'] >= self::USER_FAIL_LIMIT ) {
			return new WP_Error( 'pressbastion_2fa_paused', __( 'Too many wrong codes. Wait 15 minutes and try again.', 'pressbastion' ), array( 'status' => 429 ) );
		}

		$clean  = strtolower( preg_replace( '/[\s-]+/', '', (string) $code ) );
		$result = null;

		if ( 6 === strlen( $clean ) && ctype_digit( $clean ) ) {
			$secret = Crypto::decrypt( $record['secret'] );
			if ( false === $secret ) {
				return new WP_Error( 'pressbastion_2fa_unreadable', __( 'App codes cannot be checked for this account at the moment. Use a recovery code, or ask an administrator to reset two-factor login.', 'pressbastion' ), array( 'status' => 400 ) );
			}
			$step = Totp::verify( $secret, $clean, isset( $record['last_step'] ) ? (int) $record['last_step'] : 0 );
			if ( $step > 0 ) {
				$record['last_step'] = $step;
				update_user_meta( $user->ID, self::META, $record );
				$result = 'totp';
			}
		} elseif ( 16 === strlen( $clean ) ) {
			$recovery = get_user_meta( $user->ID, self::META_RECOVERY, true );
			if ( is_array( $recovery ) && isset( $recovery['salt'], $recovery['hashes'] ) ) {
				$hash  = hash( 'sha256', $recovery['salt'] . $clean );
				$found = null;
				foreach ( (array) $recovery['hashes'] as $index => $stored ) {
					if ( hash_equals( (string) $stored, $hash ) ) {
						$found = $index;
					}
				}
				if ( null !== $found ) {
					unset( $recovery['hashes'][ $found ] );
					$recovery['hashes'] = array_values( $recovery['hashes'] );
					update_user_meta( $user->ID, self::META_RECOVERY, $recovery );
					$left = count( $recovery['hashes'] );
					$this->log->add(
						'twofactor_recovery',
						'notice',
						/* translators: 1: username, 2: number left */
						sprintf( __( '%1$s used a recovery code. %2$d left.', 'pressbastion' ), $user->user_login, $left ),
						$user->ID
					);
					$this->tell_user(
						$user,
						__( 'A recovery code was used', 'pressbastion' ),
						/* translators: %d: number of codes left */
						sprintf( __( 'A recovery code was used on your account. You have %d left. If this was not you, change your password now.', 'pressbastion' ), $left )
					);
					$result = 'recovery';
				}
			}
		}

		if ( null !== $result ) {
			delete_transient( $fail_key );
			return $result;
		}

		++$fails['n'];
		set_transient( $fail_key, $fails, max( 1, $fails['until'] - time() ) );
		if ( $fails['n'] >= self::USER_FAIL_LIMIT ) {
			$this->log->add(
				'twofactor_paused',
				'warning',
				/* translators: 1: number of wrong codes, 2: username */
				sprintf( __( '%1$d wrong two-factor codes for %2$s. Whoever is trying has the right password, so change it.', 'pressbastion' ), $fails['n'], $user->user_login ),
				$user->ID
			);
			return new WP_Error( 'pressbastion_2fa_paused', __( 'Too many wrong codes. Wait 15 minutes and try again.', 'pressbastion' ), array( 'status' => 429 ) );
		}
		return new WP_Error( 'pressbastion_2fa_code', __( 'That code is not right, or it has already been used.', 'pressbastion' ), array( 'status' => 400 ) );
	}

	// ---------------------------------------------------------------------
	// Signing in
	// ---------------------------------------------------------------------

	public function register() {
		if ( $this->overridden() ) {
			return;
		}
		// Last in the queue, so every other check has already passed.
		add_filter( 'authenticate', array( $this, 'intercept' ), 999, 3 );
		add_action( 'login_form_' . self::ACTION, array( $this, 'handle_challenge' ) );
		add_action( 'admin_init', array( $this, 'enforce' ) );
	}

	/**
	 * The password was right. If the account uses two-factor, stop here and
	 * ask for the code instead of signing the person in.
	 */
	public function intercept( $user, $username = '', $password = '' ) {
		if ( ! $user instanceof WP_User || '' === (string) $username || '' === (string) $password ) {
			return $user;
		}
		if ( ! $this->is_enabled_for( $user->ID ) ) {
			return $user;
		}
		// Application passwords exist for programs that cannot enter a code.
		if ( did_action( 'application_password_did_authenticate' ) || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return $user;
		}
		$headless = ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || wp_doing_ajax();
		if ( $headless || headers_sent() ) {
			return new WP_Error(
				'pressbastion_2fa_required',
				__( 'This account uses two-factor login. Sign in on the login page, or use an application password for apps and scripts.', 'pressbastion' )
			);
		}

		// phpcs:disable WordPress.Security.NonceVerification -- The password has just been checked.
		$token = bin2hex( random_bytes( 32 ) );
		set_transient(
			$this->token_key( $token ),
			array(
				'user'     => $user->ID,
				'remember' => ! empty( $_POST['rememberme'] ),
				'redirect' => isset( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : '',
				'interim'  => isset( $_REQUEST['interim-login'] ),
				'tries'    => 0,
			),
			self::TOKEN_MINUTES * MINUTE_IN_SECONDS
		);
		// phpcs:enable

		$this->render_challenge( $token );
		exit;
	}

	private function token_key( $token ) {
		return 'pressbastion_2fa_tok_' . hash( 'sha256', (string) $token );
	}

	/**
	 * The second step: check the code and finish signing in.
	 */
	public function handle_challenge() {
		// Nobody is signed in yet, so the nonce guards the form and the one-time token identifies the sign-in.
		$nonce = isset( $_POST['pressbastion_2fa_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['pressbastion_2fa_nonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'pressbastion_2fa' ) ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}
		$token = isset( $_POST['pressbastion_token'] ) ? preg_replace( '/[^a-f0-9]/', '', sanitize_text_field( wp_unslash( $_POST['pressbastion_token'] ) ) ) : '';
		$code  = isset( $_POST['pressbastion_code'] ) ? sanitize_text_field( wp_unslash( $_POST['pressbastion_code'] ) ) : '';

		$key     = $this->token_key( $token );
		$pending = '' === $token ? false : get_transient( $key );
		$user    = is_array( $pending ) ? get_userdata( (int) $pending['user'] ) : false;
		if ( ! $user || ! $this->is_enabled_for( $user->ID ) ) {
			$this->render_message( __( 'That sign-in has timed out. Start again with your username and password.', 'pressbastion' ) );
		}

		if ( $this->login->is_enabled() && $this->login->is_locked( Ip::current() ) ) {
			delete_transient( $key );
			$this->render_message( __( 'Too many failed sign-in attempts. Try again later.', 'pressbastion' ) );
		}

		$result = $this->verify_code( $user, $code );
		if ( is_wp_error( $result ) ) {
			$this->log->add(
				'twofactor_failed',
				'notice',
				/* translators: %s: username */
				sprintf( __( 'Wrong two-factor code for %s.', 'pressbastion' ), $user->user_login ),
				$user->ID
			);
			/** This action is documented in wp-includes/pluggable.php */
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook, so other plugins see the failed sign-in.
			do_action( 'wp_login_failed', $user->user_login, new WP_Error( 'pressbastion_2fa_failed', $result->get_error_message() ) );

			++$pending['tries'];
			if ( $pending['tries'] >= self::TOKEN_ATTEMPTS || 'pressbastion_2fa_paused' === $result->get_error_code() ) {
				delete_transient( $key );
				$this->render_message( 'pressbastion_2fa_paused' === $result->get_error_code() ? $result->get_error_message() : __( 'Too many wrong codes. Start again with your username and password.', 'pressbastion' ) );
			}
			set_transient( $key, $pending, self::TOKEN_MINUTES * MINUTE_IN_SECONDS );
			$this->render_challenge( $token, $result->get_error_message() );
			exit;
		}

		delete_transient( $key );
		wp_set_auth_cookie( $user->ID, ! empty( $pending['remember'] ) );
		wp_set_current_user( $user->ID );
		/** This action is documented in wp-includes/user.php */
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook that every sign-in must fire.
		do_action( 'wp_login', $user->user_login, $user );

		if ( ! empty( $pending['interim'] ) && function_exists( 'login_header' ) ) {
			// The "session expired" pop-up: tell the page behind it we are back in.
			global $interim_login;
			$interim_login = 'success'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited
			login_header( '', '<p class="message">' . esc_html__( 'You have signed in successfully.', 'pressbastion' ) . '</p>' );
			echo '</div>';
			/** This action is documented in wp-login.php */
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook for the sign-in page.
			do_action( 'login_footer' );
			echo '</body></html>';
			exit;
		}

		$requested = (string) $pending['redirect'];
		$target    = '' !== $requested ? $requested : admin_url();
		/** This filter is documented in wp-login.php */
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core filter, so redirects behave as on a normal sign-in.
		$target = (string) apply_filters( 'login_redirect', $target, $requested, $user );

		if ( '' === $target || 'wp-admin/' === $target || admin_url() === $target ) {
			if ( ! $user->has_cap( 'edit_posts' ) ) {
				$target = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
			} else {
				$target = admin_url();
			}
		}
		wp_safe_redirect( $target );
		exit;
	}

	/**
	 * People whose role requires two-factor are taken to set-up until it is on.
	 */
	public function enforce() {
		if ( wp_doing_ajax() || ! is_user_logged_in() ) {
			return;
		}
		$user = wp_get_current_user();
		if ( ! $this->is_required_for( $user ) || $this->is_enabled_for( $user->ID ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Reading which screen is open.
		if ( isset( $_GET['page'] ) && self::PAGE === $_GET['page'] ) {
			return;
		}
		wp_safe_redirect( self::setup_url() );
		exit;
	}

	public static function setup_url() {
		return admin_url( ( current_user_can( 'list_users' ) ? 'users.php' : 'profile.php' ) . '?page=' . self::PAGE );
	}

	// ---------------------------------------------------------------------
	// Pages shown before anyone is signed in
	// ---------------------------------------------------------------------

	private function page_open( $title ) {
		if ( ! headers_sent() ) {
			nocache_headers();
			header( 'Content-Type: text/html; charset=' . get_option( 'blog_charset', 'UTF-8' ) );
			header( 'X-Robots-Tag: noindex, nofollow' );
			header( 'X-Frame-Options: SAMEORIGIN' );
			header( 'Referrer-Policy: no-referrer' );
		}
		$site = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
		echo '<!doctype html><html lang="' . esc_attr( get_bloginfo( 'language' ) ) . '"><head><meta charset="utf-8">';
		echo '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow">';
		echo '<title>' . esc_html( $title . ' — ' . $site ) . '</title>';
		echo '<style>
			*{box-sizing:border-box}
			body{margin:0;background:#f4f5f4;color:#1d2321;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
			main{max-width:380px;margin:12vh auto 0;padding:0 20px 40px}
			.card{padding:28px;border:1px solid #e1e4e2;border-radius:12px;background:#fff}
			h1{margin:0 0 8px;font-size:20px;line-height:1.3;color:#0b0d0c}
			p{margin:0 0 16px}
			.site{margin:0 0 16px;font-size:13px;color:#5c6661;text-align:center}
			label{display:block;margin-bottom:6px;font-weight:600}
			input[type=text]{width:100%;min-height:48px;padding:8px 12px;border:1px solid #8c9591;border-radius:8px;font:500 20px/1.2 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.06em}
			input[type=text]:focus{outline:2px solid #0b0d0c;outline-offset:1px;border-color:#0b0d0c}
			button{width:100%;min-height:48px;margin-top:16px;border:0;border-radius:8px;background:#0b0d0c;color:#fff;font-family:inherit;font-size:15px;font-weight:600;cursor:pointer}
			button:hover{background:#262b29}
			button:focus-visible{outline:2px solid #f2b33d;outline-offset:2px}
			.error{padding:10px 12px;border-left:4px solid #b32d2e;border-radius:4px;background:#fcf0f1;color:#5a1617}
			.hint{margin:16px 0 0;font-size:13px;color:#5c6661}
			.back{display:block;margin-top:20px;font-size:13px;color:#3b4440;text-align:center}
		</style></head><body><main>';
		echo '<p class="site">' . esc_html( $site ) . '</p><div class="card">';
	}

	private function page_close() {
		echo '</div><a class="back" href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Back to sign-in', 'pressbastion' ) . '</a></main></body></html>';
	}

	private function render_challenge( $token, $error = '' ) {
		$this->page_open( __( 'Two-factor code', 'pressbastion' ) );
		echo '<h1>' . esc_html__( 'Enter your two-factor code', 'pressbastion' ) . '</h1>';
		echo '<p>' . esc_html__( 'Open your authenticator app and type the 6-digit code for this site.', 'pressbastion' ) . '</p>';
		if ( '' !== $error ) {
			echo '<p class="error" role="alert">' . esc_html( $error ) . '</p>';
		}
		echo '<form method="post" action="' . esc_url( site_url( 'wp-login.php?action=' . self::ACTION, 'login_post' ) ) . '" autocomplete="off">';
		wp_nonce_field( 'pressbastion_2fa', 'pressbastion_2fa_nonce', false );
		echo '<input type="hidden" name="pressbastion_token" value="' . esc_attr( $token ) . '">';
		echo '<label for="pressbastion_code">' . esc_html__( 'Code', 'pressbastion' ) . '</label>';
		echo '<input type="text" id="pressbastion_code" name="pressbastion_code" inputmode="text" autocomplete="one-time-code" autocapitalize="off" spellcheck="false" maxlength="24" required autofocus>';
		echo '<button type="submit">' . esc_html__( 'Sign in', 'pressbastion' ) . '</button>';
		echo '</form>';
		echo '<p class="hint">' . esc_html__( 'No phone to hand? Type one of your recovery codes instead. Each one works once.', 'pressbastion' ) . '</p>';
		$this->page_close();
	}

	/**
	 * A dead end: the person has to go back to the login page.
	 */
	private function render_message( $message ) {
		$this->page_open( __( 'Sign in again', 'pressbastion' ) );
		echo '<h1>' . esc_html__( 'Sign in again', 'pressbastion' ) . '</h1>';
		echo '<p class="error" role="alert">' . esc_html( $message ) . '</p>';
		$this->page_close();
		exit;
	}

	// ---------------------------------------------------------------------
	// For administrators
	// ---------------------------------------------------------------------

	/**
	 * How many administrators there are, and how many use two-factor.
	 */
	public function coverage() {
		$ids = get_users(
			array(
				'role'   => 'administrator',
				'fields' => 'ID',
				'number' => 500,
			)
		);
		$on  = 0;
		foreach ( $ids as $id ) {
			if ( $this->is_enabled_for( $id ) ) {
				++$on;
			}
		}
		return array(
			'admins'    => count( $ids ),
			'admins_on' => $on,
		);
	}

	/**
	 * Roles on this site, with whether each one must use two-factor.
	 */
	public function roles() {
		$required = $this->required_roles();
		$out      = array();
		foreach ( wp_roles()->roles as $id => $role ) {
			$out[] = array(
				'id'       => $id,
				'name'     => translate_user_role( $role['name'] ),
				'required' => in_array( $id, $required, true ),
			);
		}
		return $out;
	}

	/**
	 * @return array{items: array, total: int}
	 */
	public function users( $page = 1, $per_page = 20, $search = '' ) {
		$args = array(
			'number'      => max( 1, min( 100, (int) $per_page ) ),
			'paged'       => max( 1, (int) $page ),
			'orderby'     => 'login',
			'order'       => 'ASC',
			'count_total' => true,
		);
		if ( '' !== $search ) {
			$args['search']         = '*' . $search . '*';
			$args['search_columns'] = array( 'user_login', 'user_email', 'display_name' );
		}
		$query = new WP_User_Query( $args );
		$names = wp_roles()->get_names();
		$items = array();
		foreach ( $query->get_results() as $user ) {
			$record  = $this->record( $user->ID );
			$roles   = array();
			foreach ( (array) $user->roles as $role ) {
				$roles[] = isset( $names[ $role ] ) ? translate_user_role( $names[ $role ] ) : $role;
			}
			$items[] = array(
				'id'         => $user->ID,
				'login'      => $user->user_login,
				'name'       => $user->display_name,
				'roles'      => $roles,
				'enabled'    => array() !== $record,
				'enabled_at' => empty( $record['enabled_at'] ) ? '' : gmdate( 'Y-m-d\TH:i:s\Z', (int) $record['enabled_at'] ),
				'required'   => $this->is_required_for( $user ),
				'is_me'      => get_current_user_id() === $user->ID,
			);
		}
		return array(
			'items' => $items,
			'total' => (int) $query->get_total(),
		);
	}
}
