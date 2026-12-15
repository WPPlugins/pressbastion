<?php
/**
 * Login protection: lock an address out after repeated failed sign-ins.
 *
 * Locked out of your own site? Add this line to wp-config.php, sign in, then
 * remove it:
 *
 *     define( 'PRESSBASTION_DISABLE_LOGIN_PROTECTION', true );
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Settings;
use PressBastion\Support\Ip;
use WP_Error;

defined( 'ABSPATH' ) || exit;

class LoginProtection {

	/** @var Settings */
	private $settings;

	/** @var ActivityLog */
	private $log;

	public function __construct( Settings $settings, ActivityLog $log ) {
		$this->settings = $settings;
		$this->log      = $log;
	}

	public function is_enabled() {
		if ( defined( 'PRESSBASTION_DISABLE_LOGIN_PROTECTION' ) && PRESSBASTION_DISABLE_LOGIN_PROTECTION ) {
			return false;
		}
		return (bool) $this->settings->get( 'login', 'enabled', true );
	}

	public function config() {
		$login = (array) $this->settings->get( 'login' );
		return array(
			'enabled'         => (bool) $login['enabled'],
			'max_attempts'    => (int) $login['max_attempts'],
			'window_minutes'  => (int) $login['window_minutes'],
			'lockout_minutes' => (int) $login['lockout_minutes'],
			'overridden'      => defined( 'PRESSBASTION_DISABLE_LOGIN_PROTECTION' ) && PRESSBASTION_DISABLE_LOGIN_PROTECTION,
		);
	}

	/**
	 * Save settings, clamped to safe ranges.
	 */
	public function update( array $values ) {
		$ranges = array(
			'max_attempts'    => array( 3, 20 ),
			'window_minutes'  => array( 1, 1440 ),
			'lockout_minutes' => array( 1, 10080 ),
		);
		if ( array_key_exists( 'enabled', $values ) ) {
			$this->settings->set( 'login', 'enabled', (bool) $values['enabled'] );
		}
		foreach ( $ranges as $key => $range ) {
			if ( array_key_exists( $key, $values ) ) {
				$this->settings->set( 'login', $key, max( $range[0], min( $range[1], (int) $values[ $key ] ) ) );
			}
		}
	}

	public function register() {
		if ( ! $this->is_enabled() ) {
			return;
		}
		// After core has checked the credentials (priority 20).
		add_filter( 'authenticate', array( $this, 'check_lock' ), 30 );
		add_action( 'wp_login_failed', array( $this, 'record_failure' ), 10, 2 );
		add_action( 'wp_login', array( $this, 'clear_failures' ) );
	}

	private function key( $prefix, $ip ) {
		return 'pressbastion_' . $prefix . '_' . md5( $ip );
	}

	public function is_locked( $ip ) {
		return '' !== $ip && false !== get_transient( $this->key( 'lock', $ip ) );
	}

	/**
	 * Refuse every sign-in from a locked address, correct password or not.
	 */
	public function check_lock( $user ) {
		$ip = Ip::current();
		if ( ! $this->is_locked( $ip ) ) {
			return $user;
		}
		return new WP_Error(
			'pressbastion_locked',
			__( 'Too many failed sign-in attempts. Try again later.', 'pressbastion' )
		);
	}

	public function record_failure( $username, $error = null ) {
		if ( is_wp_error( $error ) && 'pressbastion_locked' === $error->get_error_code() ) {
			return;
		}
		$ip = Ip::current();
		if ( '' === $ip ) {
			return;
		}

		$cfg   = $this->config();
		$key   = $this->key( 'fail', $ip );
		$count = (int) get_transient( $key ) + 1;

		if ( $count >= $cfg['max_attempts'] ) {
			set_transient( $this->key( 'lock', $ip ), time(), $cfg['lockout_minutes'] * MINUTE_IN_SECONDS );
			delete_transient( $key );
			$this->log->add(
				'lockout',
				'warning',
				sprintf(
					/* translators: 1: number of attempts, 2: minutes */
					__( 'Address locked out after %1$d failed sign-ins, for %2$d minutes.', 'pressbastion' ),
					$count,
					$cfg['lockout_minutes']
				)
			);
			return;
		}

		set_transient( $key, $count, $cfg['window_minutes'] * MINUTE_IN_SECONDS );
	}

	public function clear_failures() {
		$ip = Ip::current();
		if ( '' !== $ip ) {
			delete_transient( $this->key( 'fail', $ip ) );
		}
	}
}
