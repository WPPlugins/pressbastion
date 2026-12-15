<?php
/**
 * Client address helper.
 *
 * By default the address is REMOTE_ADDR. Forwarded headers are attacker-
 * controlled, so a header is only believed when the connection itself comes
 * from an address the site owner has listed as a trusted proxy.
 *
 * @package PressBastion
 */

namespace PressBastion\Support;

use PressBastion\Settings;

defined( 'ABSPATH' ) || exit;

class Ip {

	/** Header read for each address source. */
	const SOURCES = array(
		'remote_addr'     => '',
		'x_forwarded_for' => 'HTTP_X_FORWARDED_FOR',
		'x_real_ip'       => 'HTTP_X_REAL_IP',
		'cf_connecting'   => 'HTTP_CF_CONNECTING_IP',
	);

	/** @var string|null */
	private static $cached = null;

	public static function reset() {
		self::$cached = null;
	}

	/** The address of the machine connected to this server. */
	public static function remote() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		return self::valid( $ip ) ? $ip : '';
	}

	/** The visitor's address, after trusted proxies are taken into account. */
	public static function current() {
		if ( null !== self::$cached ) {
			return self::$cached;
		}

		$ip      = self::remote();
		$stored  = get_option( Settings::OPTION, array() );
		$network = is_array( $stored ) && isset( $stored['network'] ) && is_array( $stored['network'] ) ? $stored['network'] : array();
		$source  = isset( $network['ip_source'] ) ? $network['ip_source'] : 'remote_addr';
		$proxies = isset( $network['trusted_proxies'] ) ? (array) $network['trusted_proxies'] : array();

		if ( '' !== $ip && isset( self::SOURCES[ $source ] ) && '' !== self::SOURCES[ $source ] && self::in_list( $ip, $proxies ) ) {
			$header = self::SOURCES[ $source ];
			$value  = isset( $_SERVER[ $header ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) : '';
			$found  = self::from_header( $value, $proxies );
			if ( '' !== $found ) {
				$ip = $found;
			}
		}

		/**
		 * Filters the client IP address used for lockouts, blocking and logging.
		 *
		 * @param string $ip Address PressBastion worked out.
		 */
		$ip = (string) apply_filters( 'pressbastion_client_ip', $ip );

		self::$cached = self::valid( $ip ) ? $ip : '';
		return self::$cached;
	}

	/**
	 * Take the right-most address in a forwarded list that is not itself a
	 * trusted proxy. Anything further left can be forged by the visitor.
	 */
	private static function from_header( $value, array $proxies ) {
		$parts = array_reverse( array_map( 'trim', explode( ',', $value ) ) );
		foreach ( $parts as $part ) {
			if ( ! self::valid( $part ) ) {
				return '';
			}
			if ( ! self::in_list( $part, $proxies ) ) {
				return $part;
			}
		}
		return '';
	}

	public static function valid( $ip ) {
		return is_string( $ip ) && false !== filter_var( $ip, FILTER_VALIDATE_IP );
	}

	/**
	 * Clean up one list entry: a single address or a CIDR range.
	 *
	 * @return string Normalised entry, or '' when it is not valid.
	 */
	public static function normalise_entry( $entry ) {
		$entry = trim( (string) $entry );
		if ( self::valid( $entry ) ) {
			return inet_ntop( inet_pton( $entry ) );
		}
		if ( 1 !== substr_count( $entry, '/' ) ) {
			return '';
		}
		list( $base, $bits ) = explode( '/', $entry );
		if ( ! self::valid( $base ) || ! ctype_digit( $bits ) ) {
			return '';
		}
		$max = 4 === strlen( inet_pton( $base ) ) ? 32 : 128;
		if ( (int) $bits > $max ) {
			return '';
		}
		return inet_ntop( inet_pton( $base ) ) . '/' . (int) $bits;
	}

	/**
	 * Is the address covered by any entry (single address or CIDR range)?
	 *
	 * @param string   $ip      Address to test.
	 * @param string[] $entries Addresses and ranges.
	 */
	public static function in_list( $ip, array $entries ) {
		if ( ! self::valid( $ip ) ) {
			return false;
		}
		$packed = inet_pton( $ip );
		foreach ( $entries as $entry ) {
			$entry = is_array( $entry ) && isset( $entry['value'] ) ? $entry['value'] : $entry;
			if ( ! is_string( $entry ) || '' === $entry ) {
				continue;
			}
			if ( false === strpos( $entry, '/' ) ) {
				if ( self::valid( $entry ) && inet_pton( $entry ) === $packed ) {
					return true;
				}
				continue;
			}
			list( $base, $bits ) = explode( '/', $entry, 2 );
			if ( ! self::valid( $base ) ) {
				continue;
			}
			$base_packed = inet_pton( $base );
			if ( strlen( $base_packed ) !== strlen( $packed ) ) {
				continue;
			}
			$bits  = max( 0, min( 8 * strlen( $packed ), (int) $bits ) );
			$bytes = intdiv( $bits, 8 );
			$rest  = $bits % 8;
			if ( 0 !== strncmp( $packed, $base_packed, $bytes ) ) {
				continue;
			}
			if ( 0 === $rest ) {
				return true;
			}
			$mask = chr( ( 0xFF << ( 8 - $rest ) ) & 0xFF );
			if ( ( $packed[ $bytes ] & $mask ) === ( $base_packed[ $bytes ] & $mask ) ) {
				return true;
			}
		}
		return false;
	}
}
