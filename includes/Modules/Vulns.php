<?php
/**
 * Known vulnerabilities in what this site has installed.
 *
 * Once a day (and after updates) the names and versions of the installed
 * plugins and themes, and the WordPress version, are sent to PressBastion,
 * which answers with the ones that have known security holes and the version
 * that fixes each. Nothing is sent until the site owner switches this on. The data comes from WPVulnerability.com.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Plugin;
use PressBastion\Settings;

defined( 'ABSPATH' ) || exit;

class Vulns {

	const OPTION  = 'pressbastion_vulns';
	const REFRESH = 'pressbastion_vulns_refresh';

	/** @var Settings */
	private $settings;

	/** @var Licence */
	private $licence;

	/** @var ActivityLog */
	private $log;

	public function __construct( Settings $settings, Licence $licence, ActivityLog $log ) {
		$this->settings = $settings;
		$this->licence  = $licence;
		$this->log      = $log;
	}

	public function register() {
		add_action( Plugin::CRON_HOOK, array( $this, 'refresh' ) );
		add_action( self::REFRESH, array( $this, 'refresh' ) );
		add_action( 'upgrader_process_complete', array( $this, 'after_update' ) );
	}

	/** Checks run only after the site owner switches them on. */
	public function wanted() {
		return (bool) $this->settings->get( 'vulns', 'enabled', false );
	}

	public function after_update() {
		if ( $this->wanted() && ! wp_next_scheduled( self::REFRESH ) ) {
			wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::REFRESH );
		}
	}

	private function data() {
		$saved = get_option( self::OPTION );
		return ( is_array( $saved ) ? $saved : array() ) + array(
			'items'   => array(),
			'seen'    => array(),
			'checked' => 0,
			'count'   => 0,
			'waiting' => 0,
			'error'   => '',
		);
	}

	/** What is installed: kind/slug => name and version. */
	private function installed() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out = array();
		foreach ( get_plugins() as $file => $plugin ) {
			$slug = dirname( $file );
			$slug = '.' === $slug ? basename( $file, '.php' ) : $slug;
			if ( '' !== (string) $plugin['Version'] ) {
				$out[ 'plugin/' . strtolower( $slug ) ] = array(
					'name'    => (string) $plugin['Name'],
					'version' => (string) $plugin['Version'],
				);
			}
		}
		foreach ( wp_get_themes() as $slug => $theme ) {
			if ( '' !== (string) $theme->get( 'Version' ) ) {
				$out[ 'theme/' . strtolower( $slug ) ] = array(
					'name'    => (string) $theme->get( 'Name' ),
					'version' => (string) $theme->get( 'Version' ),
				);
			}
		}
		$out['core/wordpress'] = array(
			'name'    => 'WordPress',
			'version' => get_bloginfo( 'version' ),
		);
		return $out;
	}

	/**
	 * Ask PressBastion which installed versions have known vulnerabilities.
	 *
	 * @return true|\WP_Error|null Null when checks are not switched on.
	 */
	public function refresh() {
		if ( ! $this->wanted() ) {
			return null;
		}
		$installed = $this->installed();
		$items     = array();
		foreach ( $installed as $key => $info ) {
			list( $kind, $slug ) = explode( '/', $key, 2 );
			if ( 'core' !== $kind ) {
				$items[] = array(
					'kind'    => $kind,
					'slug'    => $slug,
					'version' => $info['version'],
				);
			}
		}

		$data   = $this->data();
		$answer = null;
		// The first check of a new plugin can take the service a moment; ask again briefly.
		for ( $pass = 0; $pass < 3; $pass++ ) {
			$answer = $this->licence->signed_post( '/api/v1/vulns', array( 'items' => $items ) );
			if ( is_wp_error( $answer ) || empty( $answer['waiting'] ) ) {
				break;
			}
		}
		if ( is_wp_error( $answer ) ) {
			$data['error'] = $answer->get_error_message();
			update_option( self::OPTION, $data, false );
			return $answer;
		}

		$found = array();
		foreach ( isset( $answer['found'] ) && is_array( $answer['found'] ) ? $answer['found'] : array() as $row ) {
			$kind = isset( $row['kind'] ) && in_array( $row['kind'], array( 'plugin', 'theme', 'core' ), true ) ? $row['kind'] : '';
			$slug = isset( $row['slug'] ) ? sanitize_key( str_replace( '.', '-', (string) $row['slug'] ) ) : '';
			$key  = $kind . '/' . ( isset( $row['slug'] ) ? strtolower( (string) $row['slug'] ) : '' );
			if ( '' === $kind || ! isset( $installed[ $key ] ) || empty( $row['vulns'] ) || ! is_array( $row['vulns'] ) ) {
				continue;
			}
			$vulns = array();
			foreach ( array_slice( $row['vulns'], 0, 25 ) as $v ) {
				if ( ! is_array( $v ) || empty( $v['id'] ) || empty( $v['title'] ) ) {
					continue;
				}
				$link    = isset( $v['link'] ) ? esc_url_raw( (string) $v['link'], array( 'https' ) ) : '';
				$vulns[] = array(
					'id'       => preg_replace( '/[^A-Za-z0-9-]/', '', (string) $v['id'] ),
					// Titles such as "Plugin < 1.2" keep their less-than sign; the screen escapes on output.
					'title'    => str_replace( '&lt;', '<', sanitize_text_field( (string) $v['title'] ) ),
					'severity' => isset( $v['severity'] ) && in_array( $v['severity'], array( 'critical', 'high', 'medium', 'low' ), true ) ? $v['severity'] : 'unknown',
					'score'    => isset( $v['score'] ) && is_numeric( $v['score'] ) ? round( (float) $v['score'], 1 ) : null,
					'fixed_in' => isset( $v['fixed_in'] ) ? sanitize_text_field( (string) $v['fixed_in'] ) : '',
					'unfixed'  => ! empty( $v['unfixed'] ),
					'cve'      => isset( $v['cve'] ) && preg_match( '/^CVE-\d{4}-\d{4,}$/', (string) $v['cve'] ) ? (string) $v['cve'] : '',
					'link'     => $link,
				);
			}
			if ( $vulns ) {
				$found[] = array(
					'kind'    => $kind,
					'slug'    => $slug,
					'key'     => $key,
					'name'    => $installed[ $key ]['name'],
					'version' => $installed[ $key ]['version'],
					'total'   => max( count( $vulns ), isset( $row['total'] ) ? (int) $row['total'] : 0 ),
					'vulns'   => $vulns,
				);
			}
		}

		// Warn once per plugin and version, not on every daily check, and in one message.
		$seen = array();
		$new  = array();
		foreach ( $found as $item ) {
			$mark          = $item['key'] . '@' . $item['version'];
			$seen[ $mark ] = 1;
			if ( isset( $data['seen'][ $mark ] ) ) {
				continue;
			}
			$fix = '';
			foreach ( $item['vulns'] as $v ) {
				if ( '' !== $v['fixed_in'] && ( '' === $fix || version_compare( $v['fixed_in'], $fix, '>' ) ) ) {
					$fix = $v['fixed_in'];
				}
			}
			if ( 'core' === $item['kind'] ) {
				$advice = __( 'update WordPress', 'pressbastion' );
			} elseif ( '' !== $fix ) {
				/* translators: %s: version number */
				$advice = sprintf( __( 'update to %s or later', 'pressbastion' ), $fix );
			} else {
				$advice = __( 'no fix known yet', 'pressbastion' );
			}
			$new[] = sprintf( '%1$s %2$s (%3$s)', $item['name'], $item['version'], $advice );
		}
		if ( $new ) {
			$more = count( $new ) - 8;
			$this->log->add(
				'vuln_found',
				'warning',
				sprintf(
					/* translators: 1: number, 2: list of plugin names with advice */
					_n( '%1$d installed item has a known vulnerability: %2$s. Open PressBastion > Scanner.', '%1$d installed items have known vulnerabilities: %2$s. Open PressBastion > Scanner.', count( $new ), 'pressbastion' ),
					count( $new ),
					implode( '; ', array_slice( $new, 0, 8 ) ) . ( $more > 0 ? '; +' . $more : '' )
				)
			);
		}

		update_option(
			self::OPTION,
			array(
				'items'   => $found,
				'seen'    => $seen,
				'checked' => time(),
				'count'   => isset( $answer['checked'] ) ? (int) $answer['checked'] : 0,
				'waiting' => isset( $answer['waiting'] ) ? (int) $answer['waiting'] : 0,
				'error'   => '',
			),
			false
		);
		return true;
	}

	public function set_enabled( $on ) {
		$this->settings->set( 'vulns', 'enabled', (bool) $on );
		if ( ! $this->wanted() ) {
			delete_option( self::OPTION );
		}
	}

	/** Results that still apply: an item drops out as soon as it is updated. */
	private function current() {
		$data = $this->data();
		if ( array() === $data['items'] || ! $this->wanted() ) {
			return array();
		}
		$installed = $this->installed();
		$out       = array();
		foreach ( $data['items'] as $item ) {
			if ( isset( $installed[ $item['key'] ] ) && $installed[ $item['key'] ]['version'] === $item['version'] ) {
				unset( $item['key'] );
				$out[] = $item;
			}
		}
		return $out;
	}

	public function open_count() {
		return count( $this->current() );
	}

	public function status() {
		$data = $this->data();
		return array(
			'wanted'     => $this->wanted(),
			'opted_in'   => (bool) $this->settings->get( 'vulns', 'enabled', false ),
			'licensed'   => $this->licence->has_key(),
			'items'      => $this->current(),
			'checked_at' => empty( $data['checked'] ) ? '' : gmdate( 'Y-m-d\TH:i:s\Z', (int) $data['checked'] ),
			'count'      => (int) $data['count'],
			'waiting'    => (int) $data['waiting'],
			'last_error' => (string) $data['error'],
			'store'      => (string) wp_parse_url( $this->licence->store_url(), PHP_URL_HOST ),
			'updates'    => admin_url( 'update-core.php' ),
		);
	}
}
