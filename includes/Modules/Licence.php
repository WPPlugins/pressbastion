<?php
/**
 * PressBastion Pro licence.
 *
 * Nothing is sent anywhere until an administrator enters a licence key. From
 * then on the plugin sends the key, this site's address and the plugin and
 * WordPress version numbers to the PressBastion store: once to activate, and
 * once a day to check the licence is still good.
 *
 * Every answer from the store is signed. The plugin checks the signature
 * against the public key below and checks that the answer carries the random
 * number sent with the request, so an answer from another server, or an old
 * answer played back, is ignored.
 *
 * A licence does not unlock code in this plugin. It tells PressBastion's
 * servers that this site may use the Pro services they run.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Plugin;
use PressBastion\Support\Crypto;
use WP_Error;

defined( 'ABSPATH' ) || exit;

class Licence {

	const OPTION     = 'pressbastion_licence';
	const STORE_URL  = 'https://pressbastion.com';
	const PUBLIC_KEY = 'DmjhkY02fqkRORsC/qz2ws9PpZJzD2Alg4XeHhwOWME=';
	const KEY_FORMAT = '/^PB(-[A-HJ-NP-Z2-9]{5}){4}$/';

	/** @var ActivityLog */
	private $log;

	/** @var Integrity */
	private $integrity;

	public function __construct( ActivityLog $log, Integrity $integrity ) {
		$this->log       = $log;
		$this->integrity = $integrity;
	}

	/** Is a licence key stored on this site, working or not? */
	public function has_key() {
		return array() !== $this->data();
	}

	/**
	 * Send a signed-answer request to the store, with this site's key if it has one.
	 *
	 * @param string $path Path on the store, e.g. /api/v1/feed.
	 * @return array|WP_Error The verified answer.
	 */
	public function signed_post( $path, array $extra = array() ) {
		$data = $this->data();
		$key  = array() === $data ? false : Crypto::decrypt( $data['key'] );
		return $this->post( $path, false === $key ? '' : $key, $extra );
	}

	public function register() {
		add_action( Plugin::CRON_HOOK, array( $this, 'daily' ) );
	}

	/** The store's address. PRESSBASTION_STORE_URL in wp-config.php overrides it, for development. */
	public function store_url() {
		return untrailingslashit( defined( 'PRESSBASTION_STORE_URL' ) ? (string) PRESSBASTION_STORE_URL : self::STORE_URL );
	}

	private function public_key() {
		return defined( 'PRESSBASTION_STORE_KEY' ) ? (string) PRESSBASTION_STORE_KEY : self::PUBLIC_KEY;
	}

	/** The address this site is licensed under. */
	public function site() {
		/**
		 * Filters the site address sent to the licence server.
		 *
		 * @param string $address Defaults to the site's home address.
		 */
		return (string) apply_filters( 'pressbastion_licence_site', home_url() );
	}

	private function data() {
		$data = get_option( self::OPTION );
		return ( is_array( $data ) && ! empty( $data['key'] ) ) ? $data : array();
	}

	private function save( array $data ) {
		update_option( self::OPTION, $data, true );
	}

	/**
	 * Is Pro switched on for this site right now?
	 *
	 * True while the last verified answer said the licence is valid and that
	 * answer has not run out. The store sets how long an answer lasts, so a
	 * short outage does not switch Pro off.
	 */
	public function is_pro() {
		$data = $this->data();
		if ( empty( $data['answer']['valid'] ) || empty( $data['answer']['valid_until'] ) ) {
			return false;
		}
		return time() < (int) strtotime( $data['answer']['valid_until'] );
	}

	/**
	 * Ask the store about a key. Returns the verified answer.
	 *
	 * @param string $action activate | check | deactivate
	 * @return array|WP_Error
	 */
	private function request( $action, $key ) {
		return $this->post( '/api/v1/licence/' . $action, $key );
	}

	private function post( $path, $key, array $extra = array() ) {
		global $wp_version;

		$nonce    = bin2hex( random_bytes( 16 ) );
		$response = wp_remote_post(
			$this->store_url() . $path,
			array(
				'timeout' => 12,
				'headers' => array(
					'Content-Type' => 'application/json',
					'Accept'       => 'application/json',
				),
				'body'    => wp_json_encode(
					$extra + array(
						'key'            => $key,
						'site'           => $this->site(),
						'nonce'          => $nonce,
						'plugin_version' => PRESSBASTION_VERSION,
						'wp_version'     => (string) $wp_version,
						'integrity'      => $this->integrity->state(),
					)
				),
			)
		);

		$host = (string) wp_parse_url( $this->store_url(), PHP_URL_HOST );
		if ( is_wp_error( $response ) ) {
			/* translators: 1: host name, 2: technical reason */
			return new WP_Error( 'pressbastion_unreachable', sprintf( __( 'Could not reach %1$s (%2$s).', 'pressbastion' ), $host, $response->get_error_message() ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 429 === $code ) {
			return new WP_Error( 'pressbastion_unreachable', __( 'Too many licence checks from this server just now. Try again in an hour.', 'pressbastion' ) );
		}
		if ( 200 !== $code ) {
			/* translators: 1: host name, 2: HTTP status code */
			return new WP_Error( 'pressbastion_unreachable', sprintf( __( '%1$s answered with an error (%2$d).', 'pressbastion' ), $host, $code ) );
		}

		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decoding a signed message, not hiding code.
		$json      = is_array( $body ) && isset( $body['payload'] ) ? base64_decode( (string) $body['payload'], true ) : false;
		$signature = is_array( $body ) && isset( $body['signature'] ) ? base64_decode( (string) $body['signature'], true ) : false;
		$public    = base64_decode( $this->public_key(), true );
		// phpcs:enable

		$genuine = false;
		if ( is_string( $json ) && is_string( $signature ) && is_string( $public ) && SODIUM_CRYPTO_SIGN_BYTES === strlen( $signature ) && SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES === strlen( $public ) ) {
			$genuine = sodium_crypto_sign_verify_detached( $signature, $json, $public );
		}
		$answer = $genuine ? json_decode( $json, true ) : null;
		if ( ! is_array( $answer ) || ! isset( $answer['nonce'] ) || ! hash_equals( $nonce, (string) $answer['nonce'] ) ) {
			return new WP_Error( 'pressbastion_not_genuine', __( 'The licence server\'s answer could not be verified, so it was ignored.', 'pressbastion' ) );
		}
		return $answer;
	}

	/** Keep only what the plugin uses from an answer. */
	private function trim( array $answer ) {
		$kept = array();
		foreach ( array( 'result', 'valid', 'plan', 'plan_name', 'sites_limit', 'sites_used', 'expires_at', 'auto_renew', 'valid_until', 'checked_at' ) as $field ) {
			$kept[ $field ] = isset( $answer[ $field ] ) ? $answer[ $field ] : null;
		}
		$kept['valid'] = true === $kept['valid'] && 'valid' === $kept['result'];
		return $kept;
	}

	/**
	 * Activate a key on this site.
	 *
	 * @return true|WP_Error
	 */
	public function activate( $typed ) {
		$key = strtoupper( preg_replace( '/\s+/', '', (string) $typed ) );
		if ( 1 !== preg_match( self::KEY_FORMAT, $key ) ) {
			return new WP_Error( 'pressbastion_key_format', __( 'That does not look like a PressBastion key. Keys look like PB-XXXXX-XXXXX-XXXXX-XXXXX.', 'pressbastion' ), array( 'status' => 400 ) );
		}
		$answer = $this->request( 'activate', $key );
		if ( is_wp_error( $answer ) ) {
			$answer->add_data( array( 'status' => 502 ) );
			return $answer;
		}
		if ( ! isset( $answer['result'], $answer['valid'] ) || 'valid' !== $answer['result'] || true !== $answer['valid'] ) {
			return new WP_Error( 'pressbastion_licence_' . sanitize_key( $answer['result'] ), $this->explain( (string) $answer['result'] ), array( 'status' => 400 ) );
		}
		$this->save(
			array(
				'key'     => Crypto::encrypt( $key ),
				'hint'    => 'PB-…-' . substr( $key, -5 ),
				'answer'  => $this->trim( $answer ),
				'checked' => time(),
				'tried'   => time(),
				'error'   => '',
			)
		);
		/* translators: %s: plan name */
		$this->log->add( 'licence_activated', 'info', sprintf( __( 'Pro licence activated (%s).', 'pressbastion' ), (string) $answer['plan_name'] ), get_current_user_id() );
		return true;
	}

	/**
	 * Check the stored key with the store.
	 *
	 * @return true|WP_Error True when the store was reached, whatever it said.
	 */
	public function check() {
		$data = $this->data();
		if ( array() === $data ) {
			return true;
		}
		$key = Crypto::decrypt( $data['key'] );
		if ( false === $key ) {
			$data['answer'] = array_merge( (array) $data['answer'], array( 'valid' => false, 'result' => 'unreadable' ) );
			$this->save( $data );
			return true;
		}

		$was_valid     = ! empty( $data['answer']['valid'] );
		$answer        = $this->request( 'check', $key );
		$data['tried'] = time();
		if ( is_wp_error( $answer ) ) {
			// Keep the last good answer; it carries its own end time.
			$data['error'] = $answer->get_error_message();
			$this->save( $data );
			return $answer;
		}
		$data['answer']  = $this->trim( $answer );
		$data['checked'] = time();
		$data['error']   = '';
		$this->save( $data );

		if ( $was_valid && ! $data['answer']['valid'] ) {
			/* translators: %s: reason */
			$this->log->add( 'licence_problem', 'warning', sprintf( __( 'Pro licence stopped working: %s', 'pressbastion' ), $this->explain( (string) $data['answer']['result'] ) ) );
		}
		return true;
	}

	/** Once a day, with the rest of the plugin's housekeeping. */
	public function daily() {
		if ( array() !== $this->data() ) {
			$this->check();
		}
	}

	/** Take the key off this site and free the site on the licence. */
	public function remove() {
		$data = $this->data();
		if ( array() === $data ) {
			return;
		}
		$key = Crypto::decrypt( $data['key'] );
		if ( false !== $key ) {
			$this->request( 'deactivate', $key ); // Best effort: the key is removed here either way.
		}
		delete_option( self::OPTION );
		$this->log->add( 'licence_removed', 'notice', __( 'Pro licence removed from this site.', 'pressbastion' ), get_current_user_id() );
	}

	/** A plain-English reason for each answer the store can give. */
	private function explain( $result ) {
		switch ( $result ) {
			case 'invalid':
				return __( 'That key is not recognised. Check it against the key in your account.', 'pressbastion' );
			case 'expired':
				return __( 'This licence has run out. Renew it in your account.', 'pressbastion' );
			case 'suspended':
				return __( 'This licence is suspended. Contact PressBastion.', 'pressbastion' );
			case 'cancelled':
				return __( 'This licence has been cancelled.', 'pressbastion' );
			case 'limit_reached':
				return __( 'This licence is already in use on as many sites as it allows. Remove a site in your account, or move to a larger plan.', 'pressbastion' );
			case 'not_activated':
				return __( 'This site has been removed from the licence. Activate the key again to use it here.', 'pressbastion' );
			case 'unreadable':
				return __( 'The stored key can no longer be read because the security keys in wp-config.php changed. Remove it and enter it again.', 'pressbastion' );
			case 'out_of_touch':
				return __( 'This site has not been able to reach PressBastion for too long, so Pro is paused. Press "Check now".', 'pressbastion' );
		}
		return __( 'This licence is not valid for this site.', 'pressbastion' );
	}

	/** Everything the Pro screen shows. The key itself never leaves the server again. */
	public function status() {
		$data = $this->data();
		$base = array(
			'state'       => 'none',
			'pro'         => false,
			'site'        => $this->site(),
			'store'       => (string) wp_parse_url( $this->store_url(), PHP_URL_HOST ),
			'account_url' => $this->store_url() . '/account',
		);
		if ( array() === $data ) {
			return $base;
		}
		$answer = (array) $data['answer'];
		$pro    = $this->is_pro();
		$reason = '';
		if ( ! $pro ) {
			$reason = ! empty( $answer['valid'] ) ? 'out_of_touch' : (string) ( isset( $answer['result'] ) ? $answer['result'] : 'invalid' );
		}
		return array_merge(
			$base,
			array(
				'state'       => $pro ? 'active' : 'problem',
				'pro'         => $pro,
				'reason'      => $reason,
				'message'     => '' === $reason ? '' : $this->explain( $reason ),
				'key_hint'    => isset( $data['hint'] ) ? (string) $data['hint'] : '',
				'plan_name'   => isset( $answer['plan_name'] ) ? (string) $answer['plan_name'] : '',
				'sites_limit' => isset( $answer['sites_limit'] ) ? (int) $answer['sites_limit'] : 0,
				'sites_used'  => isset( $answer['sites_used'] ) ? (int) $answer['sites_used'] : 0,
				'expires_at'  => isset( $answer['expires_at'] ) ? (string) $answer['expires_at'] : '',
				'auto_renew'  => ! empty( $answer['auto_renew'] ),
				'valid_until' => isset( $answer['valid_until'] ) ? (string) $answer['valid_until'] : '',
				'checked_at'  => empty( $data['checked'] ) ? '' : gmdate( 'Y-m-d\TH:i:s\Z', (int) $data['checked'] ),
				'last_error'  => isset( $data['error'] ) ? (string) $data['error'] : '',
			)
		);
	}
}
