<?php
/**
 * Settings store: one autoloaded option, merged over defaults.
 *
 * @package PressBastion
 */

namespace PressBastion;

defined( 'ABSPATH' ) || exit;

class Settings {

	const OPTION = 'pressbastion_settings';

	/** @var array|null */
	private $cache = null;

	public static function defaults() {
		return array(
			'hardening' => array(),
			'login'     => array(
				'enabled'         => true,
				'max_attempts'    => 5,
				'window_minutes'  => 15,
				'lockout_minutes' => 30,
			),
			'twofactor' => array(
				'required_roles' => array(),
			),
			'log'       => array(
				'retention_days' => 30,
			),
			'network'   => array(
				'ip_source'       => 'remote_addr',
				'trusted_proxies' => array(),
			),
			'firewall'  => array(
				'mode'           => 'learning',
				'disabled_rules' => array(),
				'blocklist'      => array(),
				'allowlist'      => array(),
			),
			'feed'      => array(
				'enabled' => false,
			),
			'rate'      => array(
				'enabled'       => false,
				'limit'         => 240,
				'miss_limit'    => 30,
				'action'        => 'throttle',
				'block_minutes' => 30,
			),
			'traffic'   => array(
				'enabled' => false,
			),
			'vulns'     => array(
				'enabled' => false,
			),
			'scanner'   => array(
				'schedule' => 'off',
			),
			'sharing'   => array(
				'attacks' => false,
				'log'     => false,
			),
			'alerts'    => array(
				'enabled' => true,
				'email'   => '',
				'events'  => array(
					'lockout'        => true,
					'admin'          => true,
					'protection_off' => true,
					'firewall'       => false,
					'twofactor'      => true,
					'scan'           => true,
					'vuln'           => true,
				),
			),
		);
	}

	public function all() {
		if ( null === $this->cache ) {
			$stored = get_option( self::OPTION, array() );
			if ( ! is_array( $stored ) ) {
				$stored = array();
			}
			$this->cache = self::merge( self::defaults(), $stored );
		}
		return $this->cache;
	}

	/**
	 * Merge stored settings over defaults. Lists (numeric arrays) are taken
	 * whole from the stored value; only keyed arrays are merged key by key.
	 */
	private static function merge( array $defaults, array $stored ) {
		foreach ( $stored as $key => $value ) {
			$is_map = is_array( $value ) && isset( $defaults[ $key ] ) && is_array( $defaults[ $key ] )
				&& array() !== $defaults[ $key ] && array_keys( $defaults[ $key ] ) !== range( 0, count( $defaults[ $key ] ) - 1 );
			$defaults[ $key ] = $is_map ? self::merge( $defaults[ $key ], $value ) : $value;
		}
		return $defaults;
	}

	public function get( $group, $key = null, $fallback = null ) {
		$all = $this->all();
		if ( ! isset( $all[ $group ] ) ) {
			return $fallback;
		}
		if ( null === $key ) {
			return $all[ $group ];
		}
		return isset( $all[ $group ][ $key ] ) ? $all[ $group ][ $key ] : $fallback;
	}

	public function set( $group, $key, $value ) {
		$all                   = $this->all();
		$all[ $group ][ $key ] = $value;
		$this->cache           = $all;
		update_option( self::OPTION, $all, true );
	}
}
