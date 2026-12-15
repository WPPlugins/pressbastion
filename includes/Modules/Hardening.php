<?php
/**
 * Hardening: one-click protections, each applied through WordPress hooks so
 * nothing is written to wp-config.php or .htaccess and every change reverses
 * the moment its switch goes off.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Settings;
use WP_Error;

defined( 'ABSPATH' ) || exit;

class Hardening {

	/** @var Settings */
	private $settings;

	/** @var ActivityLog */
	private $log;

	public function __construct( Settings $settings, ActivityLog $log ) {
		$this->settings = $settings;
		$this->log      = $log;
	}

	/**
	 * Static definitions. `forced` marks a protection the site already
	 * enforces elsewhere (for example in wp-config.php).
	 */
	private function definitions() {
		return array(
			'disable_file_editor'    => array(
				'title'       => __( 'Disable the theme and plugin file editor', 'pressbastion' ),
				'description' => __( 'Stops anyone who gets into an admin account from editing PHP files in the dashboard.', 'pressbastion' ),
				'recommended' => true,
				'forced'      => defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT,
			),
			'disable_xmlrpc'         => array(
				'title'       => __( 'Disable XML-RPC', 'pressbastion' ),
				'description' => __( 'Closes an old remote API that is a common target for password guessing and pingback abuse. Leave it on only if you use the Jetpack or WordPress mobile apps over XML-RPC.', 'pressbastion' ),
				'recommended' => true,
				'forced'      => false,
			),
			'block_user_enumeration' => array(
				'title'       => __( 'Block username discovery', 'pressbastion' ),
				'description' => __( 'Stops logged-out visitors from listing your usernames through author URLs and the REST API.', 'pressbastion' ),
				'recommended' => true,
				'forced'      => false,
			),
			'hide_wp_version'        => array(
				'title'       => __( 'Hide the WordPress version', 'pressbastion' ),
				'description' => __( 'Removes the version number from your pages and feeds so scanners cannot read it at a glance.', 'pressbastion' ),
				'recommended' => true,
				'forced'      => false,
			),
			'security_headers'       => array(
				'title'       => __( 'Send security headers', 'pressbastion' ),
				'description' => __( 'Adds X-Content-Type-Options, X-Frame-Options and Referrer-Policy headers to your pages.', 'pressbastion' ),
				'recommended' => true,
				'forced'      => false,
			),
			'disable_app_passwords'  => array(
				'title'       => __( 'Disable application passwords', 'pressbastion' ),
				'description' => __( 'Turns off long-lived API passwords. Switch this on only if no app or integration signs in to your site with one.', 'pressbastion' ),
				'recommended' => false,
				'forced'      => false,
			),
		);
	}

	/**
	 * Definitions with current state, ready for the API.
	 */
	public function items() {
		$saved = (array) $this->settings->get( 'hardening', null, array() );
		$items = array();
		foreach ( $this->definitions() as $id => $def ) {
			$items[] = array(
				'id'          => $id,
				'title'       => $def['title'],
				'description' => $def['description'],
				'recommended' => $def['recommended'],
				'forced'      => $def['forced'],
				'enabled'     => $def['forced'] || ! empty( $saved[ $id ] ),
			);
		}
		return $items;
	}

	public function exists( $id ) {
		return array_key_exists( $id, $this->definitions() );
	}

	public function is_on( $id ) {
		$saved = (array) $this->settings->get( 'hardening', null, array() );
		return ! empty( $saved[ $id ] );
	}

	public function set( $id, $enabled ) {
		if ( ! $this->exists( $id ) ) {
			return false;
		}
		$enabled = (bool) $enabled;
		if ( $this->is_on( $id ) === $enabled ) {
			return true;
		}
		$this->settings->set( 'hardening', $id, $enabled );
		$this->log->add(
			'hardening_changed',
			$enabled ? 'info' : 'warning',
			sprintf(
				/* translators: 1: protection name, 2: on or off */
				__( '"%1$s" switched %2$s.', 'pressbastion' ),
				$this->definitions()[ $id ]['title'],
				$enabled ? __( 'on', 'pressbastion' ) : __( 'off', 'pressbastion' )
			),
			get_current_user_id()
		);
		return true;
	}

	/**
	 * Whether any recommended protection is still switched off.
	 */
	public function has_recommended_off() {
		foreach ( $this->items() as $item ) {
			if ( ! empty( $item['recommended'] ) && ! $item['enabled'] ) {
				return true;
			}
		}
		return false;
	}

	public function apply_recommended() {
		foreach ( $this->definitions() as $id => $def ) {
			if ( $def['recommended'] && ! $def['forced'] ) {
				$this->set( $id, true );
			}
		}
	}

	public function register() {
		if ( $this->is_on( 'disable_file_editor' ) ) {
			add_filter( 'map_meta_cap', array( $this, 'deny_file_edit' ), 10, 2 );
		}

		if ( $this->is_on( 'disable_xmlrpc' ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array' );
			add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ) );
		}

		if ( $this->is_on( 'block_user_enumeration' ) ) {
			add_action( 'init', array( $this, 'block_author_scan' ), 1 );
			add_filter( 'rest_pre_dispatch', array( $this, 'block_rest_users' ), 10, 3 );
		}

		if ( $this->is_on( 'hide_wp_version' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
		}

		if ( $this->is_on( 'security_headers' ) ) {
			add_filter( 'wp_headers', array( $this, 'add_security_headers' ) );
		}

		if ( $this->is_on( 'disable_app_passwords' ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
	}

	public function deny_file_edit( $caps, $cap ) {
		if ( in_array( $cap, array( 'edit_themes', 'edit_plugins', 'edit_files' ), true ) ) {
			$caps[] = 'do_not_allow';
		}
		return $caps;
	}

	public function remove_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	public function block_author_scan() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( is_admin() || ! isset( $_GET['author'] ) || is_user_logged_in() ) {
			return;
		}
		wp_safe_redirect( home_url( '/' ), 302, 'PressBastion' );
		exit;
	}

	public function block_rest_users( $result, $server, $request ) {
		if ( null !== $result || is_user_logged_in() ) {
			return $result;
		}
		if ( 0 === strpos( $request->get_route(), '/wp/v2/users' ) ) {
			return new WP_Error(
				'rest_forbidden',
				__( 'Sign in to list users.', 'pressbastion' ),
				array( 'status' => 401 )
			);
		}
		return $result;
	}

	public function add_security_headers( $headers ) {
		$headers['X-Content-Type-Options'] = 'nosniff';
		$headers['X-Frame-Options']        = 'SAMEORIGIN';
		$headers['Referrer-Policy']        = 'strict-origin-when-cross-origin';
		return $headers;
	}
}
