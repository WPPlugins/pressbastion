<?php
/**
 * Rate limiting and live traffic.
 *
 * Rate limiting counts each address's requests per minute and slows down or
 * blocks the ones that go over the limits: crawlers hammering the site and
 * scanners probing for pages that do not exist. Signed-in editors, allow-listed
 * addresses and verified search engines are never limited.
 *
 * Live traffic keeps a short record of recent requests (address, page, result)
 * so the owner can see who is hitting the site right now. It is kept for a day.
 *
 * Both are off until switched on. Rescue switch for wp-config.php:
 * define( 'PRESSBASTION_DISABLE_RATE_LIMIT', true );
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Plugin;
use PressBastion\Settings;
use PressBastion\Support\Ip;

defined( 'ABSPATH' ) || exit;

class Traffic {

	const BLOCKS     = 'pressbastion_rate_blocks';
	const MAX_BLOCKS = 500;
	const KEEP_ROWS  = 5000;
	const ACTIONS    = array( 'throttle', 'block' );

	/** @var Settings */
	private $settings;

	/** @var ActivityLog */
	private $log;

	/** @var Firewall */
	private $firewall;

	/** @var bool This request is exempt from counting. */
	private $exempt = true;

	/** @var string What happened to this request, for the traffic record. */
	private $flag = '';

	public function __construct( Settings $settings, ActivityLog $log, Firewall $firewall ) {
		$this->settings = $settings;
		$this->log      = $log;
		$this->firewall = $firewall;
	}

	public static function rate_table() {
		global $wpdb;
		return $wpdb->prefix . 'pressbastion_rate';
	}

	public static function log_table() {
		global $wpdb;
		return $wpdb->prefix . 'pressbastion_traffic';
	}

	public static function install() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $wpdb->get_charset_collate();
		$rate    = self::rate_table();
		$log     = self::log_table();
		dbDelta(
			"CREATE TABLE {$rate} (
			ip varchar(45) NOT NULL,
			minute int(10) unsigned NOT NULL,
			hits int(10) unsigned NOT NULL DEFAULT 0,
			misses int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (ip, minute),
			KEY minute (minute)
			) {$charset};"
		);
		dbDelta(
			"CREATE TABLE {$log} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			created_at datetime NOT NULL,
			ip varchar(45) NOT NULL DEFAULT '',
			method varchar(8) NOT NULL DEFAULT '',
			path varchar(255) NOT NULL DEFAULT '',
			status smallint(5) unsigned NOT NULL DEFAULT 0,
			flag varchar(12) NOT NULL DEFAULT '',
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			agent varchar(190) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			KEY created_at (created_at)
			) {$charset};"
		);
	}

	public function overridden() {
		return defined( 'PRESSBASTION_DISABLE_RATE_LIMIT' ) && PRESSBASTION_DISABLE_RATE_LIMIT;
	}

	public function config() {
		$rate = (array) $this->settings->get( 'rate' );
		return array(
			'enabled'       => ! empty( $rate['enabled'] ),
			'limit'         => max( 30, min( 5000, (int) ( isset( $rate['limit'] ) ? $rate['limit'] : 240 ) ) ),
			'miss_limit'    => max( 5, min( 1000, (int) ( isset( $rate['miss_limit'] ) ? $rate['miss_limit'] : 30 ) ) ),
			'action'        => isset( $rate['action'] ) && in_array( $rate['action'], self::ACTIONS, true ) ? $rate['action'] : 'throttle',
			'block_minutes' => max( 1, min( 1440, (int) ( isset( $rate['block_minutes'] ) ? $rate['block_minutes'] : 30 ) ) ),
			'live'          => (bool) $this->settings->get( 'traffic', 'enabled', false ),
		);
	}

	public function update( array $values ) {
		foreach ( array( 'limit', 'miss_limit', 'block_minutes' ) as $key ) {
			if ( isset( $values[ $key ] ) ) {
				$this->settings->set( 'rate', $key, (int) $values[ $key ] );
			}
		}
		if ( isset( $values['action'] ) && in_array( $values['action'], self::ACTIONS, true ) ) {
			$this->settings->set( 'rate', 'action', $values['action'] );
		}
		if ( isset( $values['enabled'] ) ) {
			$on = (bool) $values['enabled'];
			if ( $on !== (bool) $this->settings->get( 'rate', 'enabled', false ) ) {
				$this->settings->set( 'rate', 'enabled', $on );
				$this->log->add( 'rate_changed', $on ? 'info' : 'notice', $on ? __( 'Rate limiting switched on.', 'pressbastion' ) : __( 'Rate limiting switched off.', 'pressbastion' ), get_current_user_id() );
			}
		}
		if ( isset( $values['live'] ) ) {
			$this->settings->set( 'traffic', 'enabled', (bool) $values['live'] );
			if ( ! $values['live'] ) {
				global $wpdb;
				$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', self::log_table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			}
		}
	}

	/** Must run before the firewall, as early as the plugin loads. */
	public function register() {
		add_action( Plugin::CRON_HOOK, array( $this, 'purge' ) );
		add_action( 'wp', array( $this, 'on_wp' ) );
		add_action( 'shutdown', array( $this, 'record' ) );
		$this->guard();
	}

	private function blocks() {
		$saved = get_option( self::BLOCKS );
		return is_array( $saved ) ? $saved : array();
	}

	private function is_trusted_user() {
		return function_exists( 'is_user_logged_in' ) && is_user_logged_in() && current_user_can( 'edit_posts' );
	}

	private function background() {
		return 'cli' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'DOING_CRON' ) && DOING_CRON );
	}

	/** Count this request and refuse it if the address is over its limit. */
	private function guard() {
		$config = $this->config();
		if ( ! $config['enabled'] || $this->overridden() || $this->background() ) {
			return;
		}
		$ip = Ip::current();
		if ( '' === $ip || Ip::in_list( $ip, $this->firewall->ip_list( 'allow' ) ) || $this->is_trusted_user() ) {
			return;
		}
		$this->exempt = false;

		$blocks = $this->blocks();
		if ( isset( $blocks[ $ip ] ) && (int) $blocks[ $ip ] > time() ) {
			$this->refuse( (int) $blocks[ $ip ] - time() );
		}
		$hits = $this->bump( $ip, 'hits' );
		if ( $hits > $config['limit'] ) {
			$this->punish( $ip, $hits, $config['limit'], false, $config );
		}
	}

	/** Pages that do not exist are counted separately: scanners produce many. */
	public function on_wp() {
		if ( $this->exempt || ! is_404() ) {
			return;
		}
		$this->flag = 'notfound';
		$config     = $this->config();
		$ip         = Ip::current();
		$misses     = $this->bump( $ip, 'misses' );
		if ( $misses > $config['miss_limit'] ) {
			$this->punish( $ip, $misses, $config['miss_limit'], true, $config );
		}
	}

	/** Add one to this minute's count for an address and return the new count. */
	private function bump( $ip, $column ) {
		global $wpdb;
		$table  = self::rate_table();
		$minute = (int) floor( time() / 60 );
		$column = 'misses' === $column ? 'misses' : 'hits';
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed table and column names; counting must not be cached.
		$changed = $wpdb->query( $wpdb->prepare( 'UPDATE %i SET %i = %i + 1 WHERE ip = %s AND minute = %d', $table, $column, $column, $ip, $minute ) );
		if ( ! $changed ) {
			$suppress = $wpdb->suppress_errors( true );
			$inserted = $wpdb->query( $wpdb->prepare( 'INSERT INTO %i (ip, minute, %i) VALUES (%s, %d, 1)', $table, $column, $ip, $minute ) );
			$wpdb->suppress_errors( $suppress );
			if ( $inserted ) {
				return 1;
			}
			$wpdb->query( $wpdb->prepare( 'UPDATE %i SET %i = %i + 1 WHERE ip = %s AND minute = %d', $table, $column, $column, $ip, $minute ) );
		}
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT %i FROM %i WHERE ip = %s AND minute = %d', $column, $table, $ip, $minute ) );
		// phpcs:enable
	}

	/** Is this really Google, Bing, Apple or Yandex? Checked by reverse DNS and remembered for a day. */
	private function verified_crawler( $ip ) {
		$agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		if ( 1 !== preg_match( '/googlebot|google-inspectiontool|bingbot|applebot|yandex/i', $agent ) ) {
			return false;
		}
		$key    = 'pressbastion_bot_' . md5( $ip );
		$cached = get_transient( $key );
		if ( false !== $cached ) {
			return '1' === (string) $cached;
		}
		$pre = apply_filters( 'pressbastion_verified_crawler', null, $ip );
		if ( null === $pre ) {
			$host = (string) gethostbyaddr( $ip );
			$pre  = 1 === preg_match( '/\.(googlebot\.com|google\.com|search\.msn\.com|applebot\.apple\.com|yandex\.(com|ru|net))$/i', $host ) && in_array( $ip, (array) gethostbynamel( $host ), true );
		}
		set_transient( $key, $pre ? '1' : '0', DAY_IN_SECONDS );
		return (bool) $pre;
	}

	private function punish( $ip, $count, $limit, $missing, array $config ) {
		if ( $this->verified_crawler( $ip ) ) {
			return;
		}
		$wait = 60 - ( time() % 60 );
		if ( 'block' === $config['action'] ) {
			$wait   = $config['block_minutes'] * MINUTE_IN_SECONDS;
			$blocks = $this->blocks();
			foreach ( $blocks as $address => $until ) {
				if ( (int) $until <= time() ) {
					unset( $blocks[ $address ] );
				}
			}
			if ( count( $blocks ) < self::MAX_BLOCKS ) {
				$blocks[ $ip ] = time() + $wait;
				update_option( self::BLOCKS, $blocks, true );
			}
		}
		// One log entry per address every ten minutes, however hard it keeps trying.
		$key = 'pressbastion_rl_' . md5( $ip );
		if ( false === get_transient( $key ) ) {
			set_transient( $key, 1, 10 * MINUTE_IN_SECONDS );
			// Plain text: this runs as the plugin loads, before translations may be loaded.
			$what = $missing
				? sprintf( '%1$d requests for missing pages in a minute (limit %2$d)', $count, $limit )
				: sprintf( '%1$d requests in a minute (limit %2$d)', $count, $limit );
			$this->log->add(
				'rate_limited',
				'warning',
				'block' === $config['action']
					? sprintf( 'Rate limit: %1$s blocked for %2$d minutes after %3$s.', $ip, $config['block_minutes'], $what )
					: sprintf( 'Rate limit: %1$s slowed down after %2$s.', $ip, $what )
			);
		}
		$this->refuse( $wait );
	}

	private function refuse( $wait ) {
		$this->flag = 'limited';
		if ( ! headers_sent() ) {
			status_header( 429 );
			nocache_headers();
			header( 'Retry-After: ' . max( 1, (int) $wait ) );
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'X-Robots-Tag: noindex' );
		}
		echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>429</title></head>';
		echo '<body style="font-family:system-ui,sans-serif;max-width:560px;margin:15vh auto;padding:0 24px;color:#1d2321">';
		echo '<h1 style="font-size:22px">Too many requests</h1>';
		echo '<p>Your address has sent too many requests to this site in a short time. Please wait a little and try again.</p>';
		echo '</body></html>';
		exit;
	}

	/** Live traffic: note this request as it ends. */
	public function record() {
		if ( ! $this->settings->get( 'traffic', 'enabled', false ) || $this->background() ) {
			return;
		}
		// The owner's own admin screens (and this screen's refreshes) are not traffic.
		$rest = defined( 'REST_REQUEST' ) && REST_REQUEST;
		if ( $this->is_trusted_user() && ( is_admin() || $rest ) ) {
			return;
		}
		global $wpdb;
		$status = (int) http_response_code();
		$flag   = $this->flag;
		if ( '' === $flag && 403 === $status ) {
			$flag = 'blocked';
		} elseif ( '' === $flag && 404 === $status ) {
			$flag = 'notfound';
		}
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			self::log_table(),
			array(
				'created_at' => gmdate( 'Y-m-d H:i:s' ),
				'ip'         => Ip::current(),
				'method'     => substr( preg_replace( '/[^A-Z]/', '', strtoupper( isset( $_SERVER['REQUEST_METHOD'] ) ? (string) $_SERVER['REQUEST_METHOD'] : '' ) ), 0, 8 ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
				'path'       => substr( sanitize_text_field( $uri ), 0, 255 ),
				'status'     => $status,
				'flag'       => $flag,
				'user_id'    => function_exists( 'get_current_user_id' ) ? get_current_user_id() : 0,
				'agent'      => substr( sanitize_text_field( isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : '' ), 0, 190 ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
			)
		);
		if ( 0 === wp_rand( 0, 199 ) ) {
			$this->purge();
		}
	}

	public function purge() {
		global $wpdb;
		$rate = self::rate_table();
		$log  = self::log_table();
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE minute < %d', $rate, (int) floor( time() / 60 ) - 60 ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %s', $log, gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ) ) );
		$newest = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i', $log ) );
		if ( $newest > self::KEEP_ROWS ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id <= %d', $log, $newest - self::KEEP_ROWS ) );
		}
		// phpcs:enable
	}

	public function unblock( $ip ) {
		$blocks = $this->blocks();
		unset( $blocks[ $ip ] );
		update_option( self::BLOCKS, $blocks, true );
	}

	/** Recent requests, newest first; or only those after a given id. */
	public function recent( $after = 0, $filter = '' ) {
		global $wpdb;
		$log   = self::log_table();
		// phpcs:disable WordPress.DB.DirectDatabaseQuery
		if ( in_array( $filter, array( 'notfound', 'blocked', 'limited' ), true ) ) {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE id > %d AND flag = %s ORDER BY id DESC LIMIT 100', $log, (int) $after, $filter ), ARRAY_A );
		} else {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE id > %d ORDER BY id DESC LIMIT 100', $log, (int) $after ), ARRAY_A );
		}
		// phpcs:enable
		$out  = array();
		foreach ( $rows as $row ) {
			$user  = (int) $row['user_id'] > 0 ? get_userdata( (int) $row['user_id'] ) : false;
			$out[] = array(
				'id'     => (int) $row['id'],
				'time'   => gmdate( 'Y-m-d\TH:i:s\Z', (int) strtotime( $row['created_at'] . ' UTC' ) ),
				'ip'     => $row['ip'],
				'method' => $row['method'],
				'path'   => $row['path'],
				'status' => (int) $row['status'],
				'flag'   => $row['flag'],
				'user'   => $user ? $user->user_login : '',
				'agent'  => $row['agent'],
			);
		}
		return $out;
	}

	public function status() {
		global $wpdb;
		$config = $this->config();
		$blocks = array();
		foreach ( $this->blocks() as $ip => $until ) {
			if ( (int) $until > time() ) {
				$blocks[] = array(
					'ip'    => $ip,
					'until' => gmdate( 'Y-m-d\TH:i:s\Z', (int) $until ),
				);
			}
		}
		$top = array();
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		if ( $config['enabled'] ) {
			$rate = self::rate_table();
			$top  = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT ip, SUM(hits) AS hits, SUM(misses) AS misses FROM %i WHERE minute >= %d GROUP BY ip ORDER BY hits DESC LIMIT 10', $rate, (int) floor( time() / 60 ) - 10 ), ARRAY_A );
		} elseif ( $config['live'] ) {
			$log = self::log_table();
			$top = (array) $wpdb->get_results( $wpdb->prepare( "SELECT ip, COUNT(*) AS hits, SUM(CASE WHEN flag = 'notfound' THEN 1 ELSE 0 END) AS misses FROM %i WHERE created_at >= %s GROUP BY ip ORDER BY hits DESC LIMIT 10", $log, gmdate( 'Y-m-d H:i:s', time() - 600 ) ), ARRAY_A );
		}
		// phpcs:enable
		foreach ( $top as &$row ) {
			$row['hits']   = (int) $row['hits'];
			$row['misses'] = (int) $row['misses'];
		}
		unset( $row );
		return $config + array(
			'overridden' => $this->overridden(),
			'blocks'     => $blocks,
			'top'        => $top,
			'my_ip'      => Ip::current(),
		);
	}
}
