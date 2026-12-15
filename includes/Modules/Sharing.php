<?php
/**
 * What a licensed site sends back to PressBastion, once an hour.
 *
 * 1. Attack reports (off by default): the IP addresses this site locked out
 *    or blocked, with a count. PressBastion blocks an address for all Pro
 *    sites once several unrelated customers have reported it.
 *
 * 2. An off-site copy of the activity log (off by default): each new entry
 *    is copied to your PressBastion account, so someone who breaks in cannot
 *    erase the record. Entries include usernames and addresses, which is why
 *    the site owner has to switch this on.
 *
 * Both are off until the site owner switches them on, and neither runs
 * without a working licence.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Settings;
use PressBastion\Support\Ip;

defined( 'ABSPATH' ) || exit;

class Sharing {

	const OPTION     = 'pressbastion_sharing';
	const CRON_HOOK  = 'pressbastion_sync';
	const MAX_IPS    = 500;
	const MAX_EVENTS = 200;

	/** @var Settings */
	private $settings;

	/** @var Licence */
	private $licence;

	public function __construct( Settings $settings, Licence $licence ) {
		$this->settings = $settings;
		$this->licence  = $licence;
	}

	/** Must run before the firewall inspects the request, to hear about blocks. */
	public function register() {
		add_action( 'pressbastion_firewall_hit', array( $this, 'on_firewall' ), 10, 3 );
		add_action( 'pressbastion_event', array( $this, 'on_event' ), 10, 1 );
		add_action( self::CRON_HOOK, array( $this, 'sync' ) );
		add_action( 'init', array( $this, 'schedule' ) );
	}

	public function schedule() {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + 10 * MINUTE_IN_SECONDS, 'hourly', self::CRON_HOOK );
		}
	}

	private function data() {
		$saved = get_option( self::OPTION );
		return ( is_array( $saved ) ? $saved : array() ) + array(
			'attacks' => array(),
			'through' => 0,
			'synced'  => 0,
			'tried'   => 0,
			'error'   => '',
		);
	}

	private function reporting() {
		return (bool) $this->settings->get( 'sharing', 'attacks', false ) && $this->licence->is_pro();
	}

	public function on_firewall( $rule, $action, $ip ) {
		// Only real blocks, and not ones made because of the shared list itself.
		if ( 'blocked' === $action && 'feed-blocklist' !== $rule ) {
			$this->note( (string) $ip, 'firewall' );
		}
	}

	public function on_event( $event ) {
		if ( 'lockout' === $event ) {
			$this->note( Ip::current(), 'login' );
		}
	}

	private function note( $ip, $kind ) {
		if ( ! $this->reporting() ) {
			return;
		}
		// Public addresses only: a private one is this site's own network.
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return;
		}
		$data = $this->data();
		if ( ! isset( $data['attacks'][ $ip ] ) ) {
			if ( count( $data['attacks'] ) >= self::MAX_IPS ) {
				return;
			}
			$data['attacks'][ $ip ] = array(
				'login'    => 0,
				'firewall' => 0,
			);
		}
		++$data['attacks'][ $ip ][ $kind ];
		update_option( self::OPTION, $data, false );
	}

	/** New activity-log entries not yet copied off-site. */
	private function new_events( $after ) {
		global $wpdb;
		$table = ActivityLog::table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is fixed.
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, created_at, event, severity, user_id, ip, message FROM %i WHERE id > %d ORDER BY id ASC LIMIT %d', $table, $after, self::MAX_EVENTS ), ARRAY_A );
		$out  = array();
		foreach ( (array) $rows as $row ) {
			$user  = (int) $row['user_id'] > 0 ? get_userdata( (int) $row['user_id'] ) : false;
			$out[] = array(
				'id'       => (int) $row['id'],
				'time'     => $row['created_at'],
				'event'    => $row['event'],
				'severity' => $row['severity'],
				'user'     => $user ? $user->user_login : '',
				'ip'       => $row['ip'],
				'message'  => $row['message'],
			);
		}
		return $out;
	}

	/**
	 * Send what has been collected.
	 *
	 * @return true|\WP_Error|null Null when there is nothing to do or no working licence.
	 */
	public function sync() {
		if ( ! $this->licence->is_pro() ) {
			return null;
		}
		$data    = $this->data();
		$attacks = array();
		if ( $this->settings->get( 'sharing', 'attacks', false ) ) {
			foreach ( $data['attacks'] as $ip => $counts ) {
				$attacks[] = array(
					'ip'       => $ip,
					'login'    => (int) $counts['login'],
					'firewall' => (int) $counts['firewall'],
				);
			}
		}
		$events = $this->settings->get( 'sharing', 'log', false ) ? $this->new_events( (int) $data['through'] ) : array();
		if ( array() === $attacks && array() === $events ) {
			return null;
		}

		$data['tried'] = time();
		$answer        = $this->licence->signed_post(
			'/api/v1/sync',
			array(
				'attacks' => $attacks,
				'events'  => $events,
			)
		);
		if ( is_wp_error( $answer ) ) {
			$data['error'] = $answer->get_error_message();
			update_option( self::OPTION, $data, false );
			return $answer;
		}
		if ( empty( $answer['accepted'] ) ) {
			$data['error'] = __( 'PressBastion did not accept the report because the licence is not working for this site.', 'pressbastion' );
			update_option( self::OPTION, $data, false );
			return new \WP_Error( 'pressbastion_sync_refused', $data['error'] );
		}

		// Keep anything recorded while the request was in flight.
		$fresh = $this->data();
		foreach ( $attacks as $sent ) {
			unset( $fresh['attacks'][ $sent['ip'] ] );
		}
		if ( $events ) {
			$fresh['through'] = max( (int) $fresh['through'], (int) ( isset( $answer['events_through'] ) ? $answer['events_through'] : 0 ) );
		}
		$fresh['synced'] = time();
		$fresh['tried']  = time();
		$fresh['error']  = '';
		update_option( self::OPTION, $fresh, false );
		return true;
	}

	public function update( array $changes ) {
		$was_on = (bool) $this->settings->get( 'sharing', 'log', false );
		foreach ( array( 'attacks', 'log' ) as $key ) {
			if ( array_key_exists( $key, $changes ) && null !== $changes[ $key ] ) {
				$this->settings->set( 'sharing', $key, (bool) $changes[ $key ] );
			}
		}
		if ( ! $this->settings->get( 'sharing', 'attacks', false ) ) {
			$data            = $this->data();
			$data['attacks'] = array();
			update_option( self::OPTION, $data, false );
		}
		// Switching the copy on starts from that moment, every time: nothing
		// written before it (or while it was off) is ever uploaded.
		if ( array_key_exists( 'log', $changes ) && null !== $changes['log'] ) {
			$on = (bool) $changes['log'];
			if ( $on && ! $was_on ) {
				global $wpdb;
				$data = $this->data();
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$data['through'] = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i', ActivityLog::table() ) );
				update_option( self::OPTION, $data, false );
			}
		}
	}

	public function status() {
		$data = $this->data();
		return array(
			'pro'        => $this->licence->is_pro(),
			'attacks'    => (bool) $this->settings->get( 'sharing', 'attacks', false ),
			'log'        => (bool) $this->settings->get( 'sharing', 'log', false ),
			'waiting'    => count( $data['attacks'] ),
			'synced_at'  => empty( $data['synced'] ) ? '' : gmdate( 'Y-m-d\TH:i:s\Z', (int) $data['synced'] ),
			'last_error' => (string) $data['error'],
			'store'      => (string) wp_parse_url( $this->licence->store_url(), PHP_URL_HOST ),
		);
	}
}
