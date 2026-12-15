<?php
/**
 * Rule updates from PressBastion.
 *
 * Downloads extra firewall rules, and for Pro sites a blocklist of attacking
 * addresses, once a day. Nothing is downloaded unless a Pro licence is
 * active on this site, or an administrator has switched "Rule updates" on.
 *
 * Sites with a working licence get new rules as they are published. Other
 * sites that opted in get the same rules 30 days later.
 *
 * Every download is signed by PressBastion and checked before use. Rules are
 * data, not code: a pattern and the parts of a request it is tested against.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Plugin;
use PressBastion\Settings;
use PressBastion\Support\Ip;

defined( 'ABSPATH' ) || exit;

class Feed {

	const OPTION    = 'pressbastion_feed';
	const MAX_RULES = 500;
	const MAX_IPS   = 20000;
	const TARGETS   = array( 'args', 'uri', 'path', 'ua', 'files', 'scan' );
	const CATS      = array( 'sql', 'xss', 'files', 'code', 'bots', 'malware' );

	/** @var Settings */
	private $settings;

	/** @var Licence */
	private $licence;

	/** @var array|null */
	private $data = null;

	public function __construct( Settings $settings, Licence $licence ) {
		$this->settings = $settings;
		$this->licence  = $licence;
	}

	/** Must run before the firewall inspects the request. */
	public function register() {
		add_filter( 'pressbastion_firewall_rules', array( $this, 'add_rules' ), 5 );
		add_filter( 'pressbastion_firewall_labels', array( $this, 'add_labels' ), 5 );
		add_filter( 'pressbastion_firewall_blocklist', array( $this, 'add_blocklist' ), 5 );
		add_filter( 'pressbastion_scan_signatures', array( $this, 'add_signatures' ), 5 );
		add_action( Plugin::CRON_HOOK, array( $this, 'daily' ), 20 );
	}

	private function data() {
		if ( null === $this->data ) {
			$saved      = get_option( self::OPTION );
			$this->data = is_array( $saved ) ? $saved : array();
		}
		return $this->data + array(
			'tier'      => '',
			'reason'    => '',
			'rules'     => array(),
			'signatures' => array(),
			'blocklist' => array(),
			'fetched'   => 0,
			'tried'     => 0,
			'error'     => '',
		);
	}

	/** Updates are wanted when there is a licence, or the owner opted in. */
	public function wanted() {
		return $this->licence->has_key() || (bool) $this->settings->get( 'feed', 'enabled', false );
	}

	public function add_rules( $rules ) {
		if ( ! $this->wanted() ) {
			return $rules;
		}
		$data = $this->data();
		foreach ( (array) $data['rules'] as $rule ) {
			$rules[] = array(
				'id'       => $rule['id'],
				'category' => $rule['category'],
				'targets'  => $rule['targets'],
				'pattern'  => $rule['pattern'],
			);
		}
		return $rules;
	}

	/** Malware signatures for the file scanner. */
	public function add_signatures( $signatures ) {
		if ( ! $this->wanted() ) {
			return $signatures;
		}
		$data = $this->data();
		foreach ( (array) $data['signatures'] as $rule ) {
			$signatures[] = array(
				'id'       => $rule['id'],
				'title'    => $rule['title'],
				'severity' => 'high',
				'pattern'  => $rule['pattern'],
			);
		}
		return $signatures;
	}

	public function add_labels( $labels ) {
		$data = $this->data();
		foreach ( (array) $data['rules'] as $rule ) {
			$labels[ $rule['id'] ] = array( $rule['title'], __( 'Delivered by PressBastion rule updates.', 'pressbastion' ) );
		}
		$labels['feed-blocklist'] = array(
			__( 'Known attacker', 'pressbastion' ),
			__( 'The request came from an address on the PressBastion blocklist.', 'pressbastion' ),
		);
		return $labels;
	}

	/**
	 * Whatever blocklist the service last sent is applied. The service sends it
	 * to licensed sites only, so there is nothing here for the plugin to gate.
	 */
	public function add_blocklist( $list ) {
		if ( ! $this->wanted() ) {
			return $list;
		}
		$data = $this->data();
		return array_merge( (array) $list, (array) $data['blocklist'] );
	}

	public function daily() {
		if ( $this->wanted() ) {
			$this->refresh();
		}
	}

	/**
	 * Download the feed now.
	 *
	 * @return true|\WP_Error
	 */
	public function refresh() {
		$data          = $this->data();
		$data['tried'] = time();
		$answer        = $this->licence->signed_post( '/api/v1/feed' );
		if ( is_wp_error( $answer ) ) {
			$data['error'] = $answer->get_error_message();
			$this->save( $data );
			return $answer;
		}

		$rules      = array();
		$signatures = array();
		foreach ( isset( $answer['rules'] ) && is_array( $answer['rules'] ) ? $answer['rules'] : array() as $rule ) {
			$clean = $this->clean_rule( $rule );
			if ( null === $clean ) {
				continue;
			}
			// A rule is either for requests (the firewall) or for files (the scanner), never both.
			if ( 'malware' === $clean['category'] || in_array( 'scan', $clean['targets'], true ) ) {
				if ( 'malware' === $clean['category'] && array( 'scan' ) === $clean['targets'] && count( $signatures ) < self::MAX_RULES ) {
					$signatures[ $clean['id'] ] = $clean;
				}
			} elseif ( count( $rules ) < self::MAX_RULES ) {
				$rules[ $clean['id'] ] = $clean;
			}
		}
		$ips = array();
		foreach ( isset( $answer['blocklist'] ) && is_array( $answer['blocklist'] ) ? $answer['blocklist'] : array() as $entry ) {
			$entry = is_string( $entry ) ? Ip::normalise_entry( $entry ) : '';
			if ( '' !== $entry && count( $ips ) < self::MAX_IPS ) {
				$ips[] = $entry;
			}
		}

		$this->save(
			array(
				'tier'      => 'pro' === ( isset( $answer['tier'] ) ? $answer['tier'] : '' ) ? 'pro' : 'free',
				'reason'    => isset( $answer['reason'] ) ? sanitize_key( $answer['reason'] ) : '',
				'delay'     => isset( $answer['delay_days'] ) ? (int) $answer['delay_days'] : 30,
				'rules'     => array_values( $rules ),
				'signatures' => array_values( $signatures ),
				'blocklist' => array_values( array_unique( $ips ) ),
				'fetched'   => time(),
				'tried'     => time(),
				'error'     => '',
			)
		);
		return true;
	}

	/**
	 * Accept a rule only if it is well formed and its pattern compiles.
	 * A broken rule is dropped; it must never break the firewall.
	 */
	private function clean_rule( $rule ) {
		if ( ! is_array( $rule ) || ! isset( $rule['id'], $rule['pattern'], $rule['targets'], $rule['category'] ) ) {
			return null;
		}
		$id      = sanitize_key( (string) $rule['id'] );
		$pattern = (string) $rule['pattern'];
		$targets = array_values( array_intersect( self::TARGETS, array_map( 'strval', (array) $rule['targets'] ) ) );
		if ( '' === $id || array() === $targets || strlen( $pattern ) > 2000 || ! in_array( $rule['category'], self::CATS, true ) ) {
			return null;
		}
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Testing whether the pattern compiles.
		if ( false === @preg_match( $pattern, '' ) || 1 === preg_match( $pattern, '' ) ) {
			return null;
		}
		return array(
			'id'       => 'feed-' . $id,
			'title'    => sanitize_text_field( isset( $rule['title'] ) ? (string) $rule['title'] : $id ),
			'category' => (string) $rule['category'],
			'targets'  => $targets,
			'pattern'  => $pattern,
		);
	}

	private function save( array $data ) {
		$this->data = $data;
		update_option( self::OPTION, $data, true );
	}

	public function set_enabled( $on ) {
		$this->settings->set( 'feed', 'enabled', (bool) $on );
		if ( ! $on && ! $this->licence->has_key() ) {
			delete_option( self::OPTION );
			$this->data = array();
		}
	}

	public function status() {
		$data = $this->data();
		$pro  = $this->licence->is_pro();
		return array(
			'wanted'     => $this->wanted(),
			'opted_in'   => (bool) $this->settings->get( 'feed', 'enabled', false ),
			'licensed'   => $this->licence->has_key(),
			'tier'       => $data['tier'],
			'reason'     => $data['reason'],
			'delay'      => isset( $data['delay'] ) ? (int) $data['delay'] : 30,
			'rules'      => count( (array) $data['rules'] ),
			'signatures' => count( (array) $data['signatures'] ),
			'blocklist'  => $pro ? count( (array) $data['blocklist'] ) : 0,
			'fetched_at' => empty( $data['fetched'] ) ? '' : gmdate( 'Y-m-d\TH:i:s\Z', (int) $data['fetched'] ),
			'last_error' => (string) $data['error'],
			'store'      => (string) wp_parse_url( $this->licence->store_url(), PHP_URL_HOST ),
		);
	}
}
