<?php
/**
 * Encrypts small secrets before they are stored in the database, so a
 * database leak on its own does not give them away.
 *
 * The key comes from wp-config.php: PRESSBASTION_KEY when it is defined,
 * otherwise the site's secure-auth key and salt.
 *
 * @package PressBastion
 */

namespace PressBastion\Support;

defined( 'ABSPATH' ) || exit;

class Crypto {

	const PREFIX = 'pb1:';

	private static function key() {
		$material = ( defined( 'PRESSBASTION_KEY' ) && is_string( PRESSBASTION_KEY ) && strlen( PRESSBASTION_KEY ) >= 32 )
			? PRESSBASTION_KEY
			: wp_salt( 'secure_auth' );
		return hash( 'sha256', 'pressbastion-secret|' . $material, true );
	}

	public static function encrypt( $plain ) {
		$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary ciphertext stored as text.
		return self::PREFIX . base64_encode( $nonce . sodium_crypto_secretbox( (string) $plain, $nonce, self::key() ) );
	}

	/**
	 * @return string|false The plain text, or false when the value cannot be
	 *                      read (damaged, or the key in wp-config.php changed).
	 */
	public static function decrypt( $stored ) {
		if ( ! is_string( $stored ) || 0 !== strpos( $stored, self::PREFIX ) ) {
			return false;
		}
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		$raw = base64_decode( substr( $stored, strlen( self::PREFIX ) ), true );
		if ( false === $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return false;
		}
		$plain = sodium_crypto_secretbox_open(
			substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
			substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
			self::key()
		);
		return false === $plain ? false : $plain;
	}
}
