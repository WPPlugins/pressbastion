<?php
/**
 * Email alerts for the events an owner needs to know about straight away.
 * Each kind of alert is throttled so an attack cannot flood the inbox.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Settings;

defined( 'ABSPATH' ) || exit;

class Alerts {

	/** Alert kind => minutes before the same kind is sent again. */
	const KINDS = array(
		'lockout'        => 15,
		'admin'          => 0,
		'protection_off' => 0,
		'firewall'       => 60,
		'twofactor'      => 60,
		'scan'           => 0,
		'vuln'           => 0,
	);

	/** @var Settings */
	private $settings;

	public function __construct( Settings $settings ) {
		$this->settings = $settings;
	}

	public function config() {
		$alerts = (array) $this->settings->get( 'alerts' );
		$events = array();
		foreach ( array_keys( self::KINDS ) as $kind ) {
			$events[ $kind ] = ! empty( $alerts['events'][ $kind ] );
		}
		return array(
			'enabled'   => ! empty( $alerts['enabled'] ),
			'email'     => (string) $alerts['email'],
			'recipient' => $this->recipient(),
			'events'    => $events,
		);
	}

	public function update( array $values ) {
		if ( array_key_exists( 'enabled', $values ) ) {
			$this->settings->set( 'alerts', 'enabled', (bool) $values['enabled'] );
		}
		if ( array_key_exists( 'email', $values ) ) {
			$email = sanitize_email( (string) $values['email'] );
			$this->settings->set( 'alerts', 'email', is_email( $email ) ? $email : '' );
		}
		if ( isset( $values['events'] ) && is_array( $values['events'] ) ) {
			$events = (array) $this->settings->get( 'alerts', 'events', array() );
			foreach ( array_keys( self::KINDS ) as $kind ) {
				if ( array_key_exists( $kind, $values['events'] ) ) {
					$events[ $kind ] = (bool) $values['events'][ $kind ];
				}
			}
			$this->settings->set( 'alerts', 'events', $events );
		}
	}

	private function recipient() {
		$email = (string) $this->settings->get( 'alerts', 'email', '' );
		return is_email( $email ) ? $email : (string) get_option( 'admin_email' );
	}

	public function register() {
		add_action( 'pressbastion_event', array( $this, 'on_event' ), 10, 3 );
		add_action( 'pressbastion_firewall_hit', array( $this, 'on_firewall' ), 10, 3 );
	}

	public function on_event( $event, $severity, $message ) {
		$kind = null;
		if ( 'lockout' === $event ) {
			$kind = 'lockout';
		} elseif ( 'admin_created' === $event || ( 'role_changed' === $event && 'warning' === $severity ) ) {
			$kind = 'admin';
		} elseif ( 'twofactor_paused' === $event ) {
			$kind = 'twofactor';
		} elseif ( 'warning' === $severity && in_array( $event, array( 'hardening_changed', 'firewall_mode', 'firewall_rule', 'twofactor_disabled', 'twofactor_reset', 'twofactor_policy', 'licence_problem' ), true ) ) {
			$kind = 'protection_off';
		} elseif ( 'vuln_found' === $event ) {
			$this->send( 'vuln', $message, __( 'A known vulnerability on your site', 'pressbastion' ) );
			return;
		} elseif ( 'scan_found' === $event ) {
			$this->send( 'scan', $message, __( 'The malware scan found something', 'pressbastion' ) );
			return;
		} elseif ( 'integrity_failed' === $event ) {
			$this->send( 'protection_off', $message, __( 'PressBastion\'s own files have been changed', 'pressbastion' ) );
			return;
		}
		if ( null !== $kind ) {
			$this->send( $kind, $message );
		}
	}

	public function on_firewall( $rule, $action, $ip ) {
		if ( 'blocked' !== $action ) {
			return;
		}
		// Runs before translations can be loaded, so this alert is in plain English.
		$this->send(
			'firewall',
			sprintf(
				'The firewall blocked a request from %1$s (rule %2$s). Further blocks in the next hour are recorded in the firewall log but not emailed.',
				$ip,
				$rule
			)
		);
	}

	private function send( $kind, $message, $title = '' ) {
		$config = $this->config();
		if ( ! $config['enabled'] || empty( $config['events'][ $kind ] ) ) {
			return;
		}

		$minutes = self::KINDS[ $kind ];
		if ( $minutes > 0 ) {
			$key = 'pressbastion_alert_' . $kind;
			if ( false !== get_transient( $key ) ) {
				return;
			}
			set_transient( $key, 1, $minutes * MINUTE_IN_SECONDS );
		}

		if ( 'firewall' === $kind ) {
			$subject = 'Attack blocked';
		} elseif ( 'lockout' === $kind ) {
			$subject = __( 'Login lockout', 'pressbastion' );
		} elseif ( 'twofactor' === $kind ) {
			$subject = __( 'Repeated wrong two-factor codes', 'pressbastion' );
		} elseif ( 'admin' === $kind ) {
			$subject = __( 'Administrator account change', 'pressbastion' );
		} else {
			$subject = __( 'A protection was switched off', 'pressbastion' );
		}
		if ( '' !== $title ) {
			$subject = $title;
		}
		$site = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );

		wp_mail(
			$config['recipient'],
			sprintf( '[%s] PressBastion: %s', $site, $subject ),
			$message . "\n\n" . home_url( '/' ) . "\n" . admin_url( 'admin.php?page=pressbastion' ) . "\n"
		);
	}
}
