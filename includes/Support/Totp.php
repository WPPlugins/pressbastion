<?php
/**
 * Time-based one-time passwords (RFC 6238): SHA-1, six digits, 30 seconds.
 * These are the settings every authenticator app supports.
 *
 * @package PressBastion
 */

namespace PressBastion\Support;

defined( 'ABSPATH' ) || exit;

class Totp {

	const DIGITS   = 6;
	const PERIOD   = 30;
	const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/**
	 * A new random secret, base32-encoded (160 bits, 32 characters).
	 */
	public static function generate_secret() {
		return self::base32_encode( random_bytes( 20 ) );
	}

	public static function base32_encode( $binary ) {
		$bits = '';
		$len  = strlen( $binary );
		for ( $i = 0; $i < $len; $i++ ) {
			$bits .= str_pad( decbin( ord( $binary[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$out .= self::ALPHABET[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $out;
	}

	/**
	 * @return string Raw bytes, or '' when the input is not valid base32.
	 */
	public static function base32_decode( $encoded ) {
		$encoded = strtoupper( preg_replace( '/[\s=-]+/', '', (string) $encoded ) );
		if ( '' === $encoded || strspn( $encoded, self::ALPHABET ) !== strlen( $encoded ) ) {
			return '';
		}
		$bits = '';
		$len  = strlen( $encoded );
		for ( $i = 0; $i < $len; $i++ ) {
			$bits .= str_pad( decbin( strpos( self::ALPHABET, $encoded[ $i ] ) ), 5, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 8 ) as $chunk ) {
			if ( 8 === strlen( $chunk ) ) {
				$out .= chr( bindec( $chunk ) );
			}
		}
		return $out;
	}

	/**
	 * The code for one time step.
	 *
	 * @param string $key  Raw secret bytes.
	 * @param int    $step Unix time divided by the period.
	 */
	public static function hotp( $key, $step ) {
		$hash   = hash_hmac( 'sha1', pack( 'N*', 0, $step ), $key, true );
		$offset = ord( $hash[19] ) & 0x0f;
		$value  = ( ( ord( $hash[ $offset ] ) & 0x7f ) << 24 )
			| ( ord( $hash[ $offset + 1 ] ) << 16 )
			| ( ord( $hash[ $offset + 2 ] ) << 8 )
			| ord( $hash[ $offset + 3 ] );
		return str_pad( (string) ( $value % ( 10 ** self::DIGITS ) ), self::DIGITS, '0', STR_PAD_LEFT );
	}

	/**
	 * Check a code against the current time step and its neighbours.
	 *
	 * @param string   $secret     Base32 secret.
	 * @param string   $code       What the person typed.
	 * @param int      $after_step Only accept steps later than this one, so a code cannot be used twice.
	 * @param int      $window     Steps either side of now to accept, for clocks that are slightly out.
	 * @param int|null $now        Unix time; null means now.
	 * @return int The matching time step, or 0 when the code is wrong.
	 */
	public static function verify( $secret, $code, $after_step = 0, $window = 1, $now = null ) {
		$code = preg_replace( '/\D+/', '', (string) $code );
		$key  = self::base32_decode( $secret );
		if ( self::DIGITS !== strlen( $code ) || '' === $key ) {
			return 0;
		}
		$current = (int) floor( ( null === $now ? time() : (int) $now ) / self::PERIOD );
		$match   = 0;
		// Every candidate is checked, so the time taken does not reveal which one matched.
		for ( $i = -$window; $i <= $window; $i++ ) {
			$step = $current + $i;
			if ( hash_equals( self::hotp( $key, $step ), $code ) && $step > $after_step ) {
				$match = $step;
			}
		}
		return $match;
	}

	/**
	 * The otpauth:// address an authenticator app reads from a QR code.
	 */
	public static function uri( $secret, $account, $issuer ) {
		$issuer  = trim( preg_replace( '/[\s:]+/', ' ', (string) $issuer ) );
		$account = trim( preg_replace( '/[\s:]+/', ' ', (string) $account ) );
		if ( '' === $issuer ) {
			$issuer = 'WordPress';
		}
		return 'otpauth://totp/' . rawurlencode( $issuer ) . ':' . rawurlencode( $account )
			. '?secret=' . $secret . '&issuer=' . rawurlencode( $issuer )
			. '&algorithm=SHA1&digits=' . self::DIGITS . '&period=' . self::PERIOD;
	}
}
