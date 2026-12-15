<?php
/**
 * Tamper check for PressBastion's own files.
 *
 * Every release ships manifest.json, a SHA-256 for each file, and
 * manifest-signature.txt, a signature of that list made with PressBastion's release
 * key. Once a day the plugin checks the signature and compares every file.
 *
 * A changed file never switches protection off: a security plugin that
 * disables itself would leave the site worse off. The site owner is warned,
 * and the result is reported with licence checks, so PressBastion's servers
 * can withhold Pro services from a modified copy.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Plugin;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

defined( 'ABSPATH' ) || exit;

class Integrity {

	const OPTION      = 'pressbastion_integrity';
	const RELEASE_KEY = 'g8JZUjl5AQHVOJx9Nrh4DR6uaQJpn7mkvFQC097CpTY=';
	const LIST_LIMIT  = 40;

	/** @var ActivityLog */
	private $log;

	public function __construct( ActivityLog $log ) {
		$this->log = $log;
	}

	public function register() {
		add_action( Plugin::CRON_HOOK, array( $this, 'check' ) );
		// Check again straight after any plugin update.
		add_action( 'upgrader_process_complete', array( $this, 'forget' ) );
	}

	public function forget() {
		delete_option( self::OPTION );
	}

	/**
	 * Compare the files on disk with the signed list.
	 *
	 * @return array{status: string, changed: string[], missing: string[], added: string[]}
	 */
	public function scan() {
		$dir    = PRESSBASTION_DIR;
		$result = array(
			'status'  => 'ok',
			'changed' => array(),
			'missing' => array(),
			'added'   => array(),
			// True only when the file list itself carries a valid signature.
			'verified' => false,
		);

		$json = is_readable( $dir . 'manifest.json' ) ? (string) file_get_contents( $dir . 'manifest.json' ) : '';
		// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decoding a signature.
		$sig = is_readable( $dir . 'manifest-signature.txt' ) ? base64_decode( trim( (string) file_get_contents( $dir . 'manifest-signature.txt' ) ), true ) : false;
		$key = base64_decode( self::RELEASE_KEY, true );
		// phpcs:enable
		if ( '' === $json || false === $sig ) {
			// Every release ships a signed list. If it is gone, someone removed it: treat that as tampering.
			$result['status']  = 'modified';
			$result['missing'] = array_values( array_filter( array( '' === $json ? 'manifest.json' : '', false === $sig ? 'manifest-signature.txt' : '' ) ) );
			return $result;
		}
		$genuine = SODIUM_CRYPTO_SIGN_BYTES === strlen( $sig ) && sodium_crypto_sign_verify_detached( $sig, $json, $key );
		$list    = $genuine ? json_decode( $json, true ) : null;
		if ( ! is_array( $list ) || empty( $list['files'] ) || ! is_array( $list['files'] ) ) {
			$result['status']  = 'modified';
			$result['changed'] = array( 'manifest.json' );
			return $result;
		}

		$result['verified'] = true;
		foreach ( $list['files'] as $path => $hash ) {
			$file = $dir . $path;
			if ( false !== strpos( $path, '..' ) ) {
				continue;
			}
			if ( ! is_file( $file ) ) {
				$result['missing'][] = $path;
			} elseif ( ! hash_equals( (string) $hash, (string) hash_file( 'sha256', $file ) ) ) {
				$result['changed'][] = $path;
			}
		}

		// PHP files that are not part of the release: the usual shape of a planted backdoor.
		$files = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ) );
		foreach ( $files as $file ) {
			$path = str_replace( '\\', '/', substr( $file->getPathname(), strlen( $dir ) ) );
			if ( $file->isFile() && 'php' === strtolower( $file->getExtension() ) && 0 !== strpos( $path, 'node_modules/' ) && ! isset( $list['files'][ $path ] ) ) {
				$result['added'][] = $path;
			}
		}

		if ( $result['changed'] || $result['missing'] || $result['added'] ) {
			$result['status'] = 'modified';
		}
		foreach ( array( 'changed', 'missing', 'added' ) as $kind ) {
			$result[ $kind ] = array_slice( $result[ $kind ], 0, self::LIST_LIMIT );
		}
		return $result;
	}

	/** Scan now, remember the result, and warn if the files have just become modified. */
	public function check() {
		$before = get_option( self::OPTION );
		$result = $this->scan();
		$result['checked'] = time();
		$result['version'] = PRESSBASTION_VERSION;
		update_option( self::OPTION, $result, false );

		$was_modified = is_array( $before ) && 'modified' === ( isset( $before['status'] ) ? $before['status'] : '' );
		if ( 'modified' === $result['status'] && ! $was_modified ) {
			$names = array_merge( $result['changed'], $result['missing'], $result['added'] );
			$this->log->add(
				'integrity_failed',
				'warning',
				sprintf(
					/* translators: 1: number of files, 2: file names */
					__( 'PressBastion\'s own files do not match the release: %1$d file(s), including %2$s. If you did not change them, treat this as a break-in: reinstall the plugin and check the site.', 'pressbastion' ),
					count( $names ),
					implode( ', ', array_slice( $names, 0, 3 ) )
				)
			);
		}
		return $result;
	}

	/** The last result, scanning first if there is none for this version. */
	public function result() {
		$saved = get_option( self::OPTION );
		if ( ! is_array( $saved ) || ! isset( $saved['status'], $saved['version'] ) || PRESSBASTION_VERSION !== $saved['version'] ) {
			$saved = $this->check();
		}
		return $saved;
	}

	/** ok | modified, as last recorded. Never scans, so it is safe on any request. */
	public function state() {
		$saved = get_option( self::OPTION );
		return ( is_array( $saved ) && isset( $saved['status'], $saved['version'] ) && PRESSBASTION_VERSION === $saved['version'] ) ? (string) $saved['status'] : '';
	}

	public function status() {
		$r = $this->result();
		return array(
			'status'     => $r['status'],
			'changed'    => $r['changed'],
			'missing'    => $r['missing'],
			'added'      => $r['added'],
			'checked_at' => empty( $r['checked'] ) ? '' : gmdate( 'Y-m-d\TH:i:s\Z', (int) $r['checked'] ),
		);
	}
}
