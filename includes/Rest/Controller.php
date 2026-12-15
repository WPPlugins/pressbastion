<?php
/**
 * REST API used by the admin app. Routes require manage_options, except the
 * /2fa/me routes, which let any signed-in person manage two-factor login for
 * their own account. WordPress checks the REST nonce before the permission
 * callback runs.
 *
 * @package PressBastion
 */

namespace PressBastion\Rest;

use PressBastion\Plugin;
use PressBastion\Support\Ip;
use WP_Error;
use WP_REST_Request;
use WP_REST_Server;

defined( 'ABSPATH' ) || exit;

class Controller {

	const REST_NAMESPACE = 'pressbastion/v1';

	/** @var Plugin */
	private $plugin;

	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	public function can_manage() {
		return current_user_can( 'manage_options' );
	}

	/**
	 * Scanning and deleting files touches the whole installation. On a
	 * multisite network that is shared by every site, so only a network
	 * administrator may do it.
	 */
	public function can_manage_files() {
		return is_multisite() ? current_user_can( 'manage_network_options' ) : current_user_can( 'manage_options' );
	}

	public function is_signed_in() {
		return is_user_logged_in();
	}

	public function register_routes() {
		$code = array(
			'code' => array(
				'type'              => 'string',
				'required'          => true,
				'sanitize_callback' => 'sanitize_text_field',
			),
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/feed',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_feed' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_feed' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'enabled' => array( 'type' => 'boolean' ),
						'refresh' => array( 'type' => 'boolean' ),
					),
				),
			)
		);
		register_rest_route(
			self::REST_NAMESPACE,
			'/scan',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_scan' ),
					'permission_callback' => array( $this, 'can_manage_files' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_scan' ),
					'permission_callback' => array( $this, 'can_manage_files' ),
					'args'                => array(
						'action'   => array(
							'type' => 'string',
							'enum' => array( 'start', 'step', 'cancel', 'ignore', 'unignore', 'delete' ),
						),
						'id'       => array( 'type' => 'string' ),
						'schedule' => array(
							'type' => 'string',
							'enum' => array( 'off', 'daily', 'weekly' ),
						),
					),
				),
			)
		);
		register_rest_route(
			self::REST_NAMESPACE,
			'/traffic',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_traffic' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_traffic' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'enabled'       => array( 'type' => 'boolean' ),
						'live'          => array( 'type' => 'boolean' ),
						'limit'         => array(
							'type'    => 'integer',
							'minimum' => 30,
							'maximum' => 5000,
						),
						'miss_limit'    => array(
							'type'    => 'integer',
							'minimum' => 5,
							'maximum' => 1000,
						),
						'block_minutes' => array(
							'type'    => 'integer',
							'minimum' => 1,
							'maximum' => 1440,
						),
						'action'        => array(
							'type' => 'string',
							'enum' => array( 'throttle', 'block' ),
						),
						'unblock'       => array( 'type' => 'string' ),
					),
				),
			)
		);
		register_rest_route(
			self::REST_NAMESPACE,
			'/traffic/log',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_traffic_log' ),
				'permission_callback' => array( $this, 'can_manage' ),
				'args'                => array(
					'after'  => array( 'type' => 'integer' ),
					'filter' => array( 'type' => 'string' ),
				),
			)
		);
		register_rest_route(
			self::REST_NAMESPACE,
			'/vulns',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_vulns' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_vulns' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'enabled' => array( 'type' => 'boolean' ),
						'refresh' => array( 'type' => 'boolean' ),
					),
				),
			)
		);
		register_rest_route(
			self::REST_NAMESPACE,
			'/sharing',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_sharing' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_sharing' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'attacks' => array( 'type' => 'boolean' ),
						'log'     => array( 'type' => 'boolean' ),
						'sync'    => array( 'type' => 'boolean' ),
					),
				),
			)
		);
		register_rest_route(
			self::REST_NAMESPACE,
			'/integrity',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_integrity' ),
					'permission_callback' => array( $this, 'can_manage_files' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'check_integrity' ),
					'permission_callback' => array( $this, 'can_manage_files' ),
				),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/licence',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_licence' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'activate_licence' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'key' => array(
							'type'              => 'string',
							'required'          => true,
							'sanitize_callback' => 'sanitize_text_field',
						),
					),
				),
				array(
					'methods'             => WP_REST_Server::DELETABLE,
					'callback'            => array( $this, 'remove_licence' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
			)
		);
		register_rest_route(
			self::REST_NAMESPACE,
			'/licence/check',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'check_licence' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/2fa/me',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_my_2fa' ),
				'permission_callback' => array( $this, 'is_signed_in' ),
			)
		);
		register_rest_route(
			self::REST_NAMESPACE,
			'/2fa/me/start',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'start_my_2fa' ),
				'permission_callback' => array( $this, 'is_signed_in' ),
			)
		);
		foreach ( array( 'confirm', 'disable', 'recovery' ) as $step ) {
			register_rest_route(
				self::REST_NAMESPACE,
				'/2fa/me/' . $step,
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, $step . '_my_2fa' ),
					'permission_callback' => array( $this, 'is_signed_in' ),
					'args'                => $code,
				)
			);
		}

		register_rest_route(
			self::REST_NAMESPACE,
			'/2fa',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_2fa' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'page'   => array(
							'type'    => 'integer',
							'default' => 1,
							'minimum' => 1,
						),
						'search' => array(
							'type'              => 'string',
							'default'           => '',
							'sanitize_callback' => 'sanitize_text_field',
						),
					),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_2fa' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'required_roles' => array(
							'type'     => 'array',
							'required' => true,
							'items'    => array( 'type' => 'string' ),
						),
					),
				),
			)
		);
		register_rest_route(
			self::REST_NAMESPACE,
			'/2fa/users/(?P<id>\d+)/reset',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'reset_2fa' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/status',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_status' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/hardening',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_hardening' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_hardening' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'id'      => array(
							'type'              => 'string',
							'required'          => true,
							'sanitize_callback' => 'sanitize_key',
						),
						'enabled' => array(
							'type'     => 'boolean',
							'required' => true,
						),
					),
				),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/hardening/recommended',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'apply_recommended' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/login',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_login' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_login' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'enabled'         => array( 'type' => 'boolean' ),
						'max_attempts'    => array( 'type' => 'integer' ),
						'window_minutes'  => array( 'type' => 'integer' ),
						'lockout_minutes' => array( 'type' => 'integer' ),
					),
				),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/log',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_log' ),
				'permission_callback' => array( $this, 'can_manage' ),
				'args'                => array(
					'page'     => array(
						'type'    => 'integer',
						'default' => 1,
						'minimum' => 1,
					),
					'per_page' => array(
						'type'    => 'integer',
						'default' => 20,
						'minimum' => 1,
						'maximum' => 100,
					),
				),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/firewall',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_firewall' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_firewall' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'mode'    => array(
							'type' => 'string',
							'enum' => array( 'off', 'learning', 'blocking' ),
						),
						'rule'    => array(
							'type'              => 'string',
							'sanitize_callback' => 'sanitize_text_field',
						),
						'enabled' => array( 'type' => 'boolean' ),
					),
				),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/firewall/log',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_firewall_log' ),
				'permission_callback' => array( $this, 'can_manage' ),
				'args'                => array(
					'page'     => array(
						'type'    => 'integer',
						'default' => 1,
						'minimum' => 1,
					),
					'per_page' => array(
						'type'    => 'integer',
						'default' => 20,
						'minimum' => 1,
						'maximum' => 100,
					),
				),
			)
		);

		$ip_args = array(
			'list'  => array(
				'type'     => 'string',
				'enum'     => array( 'block', 'allow' ),
				'required' => true,
			),
			'value' => array(
				'type'              => 'string',
				'required'          => true,
				'sanitize_callback' => 'sanitize_text_field',
			),
			'note'  => array(
				'type'              => 'string',
				'default'           => '',
				'sanitize_callback' => 'sanitize_text_field',
			),
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/firewall/ips',
			array(
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'add_ip' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => $ip_args,
				),
				array(
					'methods'             => WP_REST_Server::DELETABLE,
					'callback'            => array( $this, 'remove_ip' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => $ip_args,
				),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/settings',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_settings' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'set_settings' ),
					'permission_callback' => array( $this, 'can_manage' ),
					'args'                => array(
						'network' => array( 'type' => 'object' ),
						'alerts'  => array( 'type' => 'object' ),
					),
				),
			)
		);
	}

	public function get_status() {
		$items = $this->plugin->hardening->items();
		$on    = count( wp_list_filter( $items, array( 'enabled' => true ) ) );
		$log   = $this->plugin->log->query( 1, 5 );

		return rest_ensure_response(
			array(
				'version'   => PRESSBASTION_VERSION,
				'score'     => $this->plugin->score(),
				'hardening' => array(
					'on'    => $on,
					'total' => count( $items ),
				),
				'login'     => $this->plugin->login->config(),
				'firewall'  => array(
					'mode'       => $this->plugin->firewall->mode(),
					'overridden' => $this->plugin->firewall->overridden(),
					'stats'      => $this->plugin->firewall->stats(),
				),
				'twofactor' => array_merge(
					$this->plugin->twofactor->coverage(),
					array(
						'overridden' => $this->plugin->twofactor->overridden(),
						'mine'       => $this->plugin->twofactor->is_enabled_for( get_current_user_id() ),
					)
				),
				'pro'       => $this->plugin->licence->is_pro(),
				'integrity' => $this->plugin->integrity->result()['status'],
				'scan_open' => $this->plugin->scanner->open_count(),
				'vuln_open' => $this->plugin->vulns->open_count(),
				'quick_fix' => $this->plugin->hardening->has_recommended_off() || ! $this->plugin->settings->get( 'login', 'enabled', true ),
				'recent'    => $log['items'],
			)
		);
	}

	// ---------------------------------------------------------------------
	// Rule updates and the tamper check
	// ---------------------------------------------------------------------

	public function get_feed() {
		return rest_ensure_response( $this->plugin->feed->status() );
	}

	public function set_feed( WP_REST_Request $request ) {
		$feed = $this->plugin->feed;
		if ( null !== $request->get_param( 'enabled' ) ) {
			$feed->set_enabled( (bool) $request->get_param( 'enabled' ) );
		}
		$error = '';
		if ( $feed->wanted() && ( $request->get_param( 'refresh' ) || $request->get_param( 'enabled' ) ) ) {
			$result = $feed->refresh();
			$error  = is_wp_error( $result ) ? $result->get_error_message() : '';
		}
		$status = $feed->status();
		if ( '' !== $error ) {
			$status['last_error'] = $error;
		}
		return rest_ensure_response( $status );
	}

	public function get_traffic() {
		return rest_ensure_response( $this->plugin->traffic->status() );
	}

	public function set_traffic( WP_REST_Request $request ) {
		$traffic = $this->plugin->traffic;
		$values  = array();
		foreach ( array( 'enabled', 'live', 'limit', 'miss_limit', 'block_minutes', 'action' ) as $key ) {
			if ( null !== $request->get_param( $key ) ) {
				$values[ $key ] = $request->get_param( $key );
			}
		}
		$traffic->update( $values );
		if ( null !== $request->get_param( 'unblock' ) ) {
			$traffic->unblock( (string) $request->get_param( 'unblock' ) );
		}
		return rest_ensure_response( $traffic->status() );
	}

	public function get_traffic_log( WP_REST_Request $request ) {
		return rest_ensure_response(
			array(
				'items' => $this->plugin->traffic->recent( (int) $request->get_param( 'after' ), (string) $request->get_param( 'filter' ) ),
			)
		);
	}

	public function get_vulns() {
		return rest_ensure_response( $this->plugin->vulns->status() );
	}

	public function set_vulns( WP_REST_Request $request ) {
		$vulns = $this->plugin->vulns;
		if ( null !== $request->get_param( 'enabled' ) ) {
			$vulns->set_enabled( (bool) $request->get_param( 'enabled' ) );
		}
		if ( $request->get_param( 'refresh' ) || true === $request->get_param( 'enabled' ) ) {
			$vulns->refresh();
		}
		return rest_ensure_response( $vulns->status() );
	}

	public function get_scan() {
		return rest_ensure_response( $this->plugin->scanner->status() );
	}

	public function set_scan( WP_REST_Request $request ) {
		$scanner = $this->plugin->scanner;
		$id      = (string) $request->get_param( 'id' );
		$result  = true;
		if ( null !== $request->get_param( 'schedule' ) ) {
			$scanner->set_schedule( (string) $request->get_param( 'schedule' ) );
		}
		switch ( (string) $request->get_param( 'action' ) ) {
			case 'start':
				$scanner->start( 'manual' );
				$scanner->step( 5 );
				break;
			case 'step':
				$scanner->step( 8 );
				break;
			case 'cancel':
				$scanner->cancel();
				break;
			case 'ignore':
				$result = $scanner->ignore( $id, true );
				break;
			case 'unignore':
				$result = $scanner->ignore( $id, false );
				break;
			case 'delete':
				$result = $scanner->delete( $id );
				break;
		}
		if ( is_wp_error( $result ) ) {
			$result->add_data( array( 'status' => 409 ) );
			return $result;
		}
		return rest_ensure_response( $scanner->status() );
	}

	public function get_sharing() {
		return rest_ensure_response( $this->plugin->sharing->status() );
	}

	public function set_sharing( WP_REST_Request $request ) {
		$sharing = $this->plugin->sharing;
		$sharing->update(
			array(
				'attacks' => $request->get_param( 'attacks' ),
				'log'     => $request->get_param( 'log' ),
			)
		);
		$error = '';
		if ( $request->get_param( 'sync' ) ) {
			$result = $sharing->sync();
			$error  = is_wp_error( $result ) ? $result->get_error_message() : '';
		}
		$status = $sharing->status();
		if ( '' !== $error ) {
			$status['last_error'] = $error;
		}
		return rest_ensure_response( $status );
	}

	public function get_integrity() {
		return rest_ensure_response( $this->plugin->integrity->status() );
	}

	public function check_integrity() {
		$this->plugin->integrity->check();
		return $this->get_integrity();
	}

	// ---------------------------------------------------------------------
	// Pro licence
	// ---------------------------------------------------------------------

	public function get_licence() {
		return rest_ensure_response( $this->plugin->licence->status() );
	}

	public function activate_licence( WP_REST_Request $request ) {
		$result = $this->plugin->licence->activate( $request->get_param( 'key' ) );
		return is_wp_error( $result ) ? $result : $this->get_licence();
	}

	public function check_licence() {
		$result = $this->plugin->licence->check();
		$status = $this->plugin->licence->status();
		if ( is_wp_error( $result ) ) {
			$status['last_error'] = $result->get_error_message();
		}
		return rest_ensure_response( $status );
	}

	public function remove_licence() {
		$this->plugin->licence->remove();
		return $this->get_licence();
	}

	// ---------------------------------------------------------------------
	// Two-factor login
	// ---------------------------------------------------------------------

	public function get_my_2fa() {
		return rest_ensure_response( $this->plugin->twofactor->status( wp_get_current_user() ) );
	}

	public function start_my_2fa() {
		$result = $this->plugin->twofactor->start( wp_get_current_user() );
		return is_wp_error( $result ) ? $result : rest_ensure_response( $result );
	}

	public function confirm_my_2fa( WP_REST_Request $request ) {
		$result = $this->plugin->twofactor->confirm( wp_get_current_user(), $request->get_param( 'code' ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return rest_ensure_response( array_merge( $this->plugin->twofactor->status( wp_get_current_user() ), $result ) );
	}

	public function disable_my_2fa( WP_REST_Request $request ) {
		$result = $this->plugin->twofactor->disable( wp_get_current_user(), $request->get_param( 'code' ) );
		return is_wp_error( $result ) ? $result : $this->get_my_2fa();
	}

	public function recovery_my_2fa( WP_REST_Request $request ) {
		$result = $this->plugin->twofactor->regenerate( wp_get_current_user(), $request->get_param( 'code' ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return rest_ensure_response( array_merge( $this->plugin->twofactor->status( wp_get_current_user() ), $result ) );
	}

	public function get_2fa( WP_REST_Request $request ) {
		$twofactor = $this->plugin->twofactor;
		return rest_ensure_response(
			array(
				'overridden' => $twofactor->overridden(),
				'roles'      => $twofactor->roles(),
				'coverage'   => $twofactor->coverage(),
				'users'      => $twofactor->users( $request->get_param( 'page' ), 20, (string) $request->get_param( 'search' ) ),
			)
		);
	}

	public function set_2fa( WP_REST_Request $request ) {
		$this->plugin->twofactor->set_required_roles( (array) $request->get_param( 'required_roles' ) );
		return $this->get_2fa( $request );
	}

	public function reset_2fa( WP_REST_Request $request ) {
		$id = (int) $request->get_param( 'id' );
		if ( ! current_user_can( 'edit_user', $id ) ) {
			return new WP_Error( 'pressbastion_forbidden', __( 'You are not allowed to change this user.', 'pressbastion' ), array( 'status' => 403 ) );
		}
		$result = $this->plugin->twofactor->reset( $id );
		return is_wp_error( $result ) ? $result : $this->get_2fa( $request );
	}

	public function get_hardening() {
		return rest_ensure_response( $this->plugin->hardening->items() );
	}

	public function set_hardening( WP_REST_Request $request ) {
		$id = $request->get_param( 'id' );
		if ( ! $this->plugin->hardening->exists( $id ) ) {
			return new WP_Error( 'pressbastion_unknown', __( 'Unknown protection.', 'pressbastion' ), array( 'status' => 404 ) );
		}
		$this->plugin->hardening->set( $id, (bool) $request->get_param( 'enabled' ) );
		return $this->get_hardening();
	}

	public function apply_recommended() {
		$this->plugin->hardening->apply_recommended();
		return $this->get_hardening();
	}

	public function get_login() {
		return rest_ensure_response( $this->plugin->login->config() );
	}

	public function set_login( WP_REST_Request $request ) {
		$values = array();
		foreach ( array( 'enabled', 'max_attempts', 'window_minutes', 'lockout_minutes' ) as $key ) {
			if ( $request->has_param( $key ) ) {
				$values[ $key ] = $request->get_param( $key );
			}
		}
		$this->plugin->login->update( $values );
		return $this->get_login();
	}

	public function get_log( WP_REST_Request $request ) {
		return rest_ensure_response(
			$this->plugin->log->query( $request->get_param( 'page' ), $request->get_param( 'per_page' ) )
		);
	}

	public function get_firewall() {
		$firewall = $this->plugin->firewall;
		return rest_ensure_response(
			array(
				'mode'       => $firewall->mode(),
				'overridden' => $firewall->overridden(),
				'rules'      => $firewall->rules_for_api(),
				'stats'      => $firewall->stats(),
				'blocklist'  => $firewall->ip_list( 'block' ),
				'allowlist'  => $firewall->ip_list( 'allow' ),
				'my_ip'      => Ip::current(),
			)
		);
	}

	public function set_firewall( WP_REST_Request $request ) {
		$firewall = $this->plugin->firewall;
		if ( $request->has_param( 'mode' ) ) {
			$firewall->set_mode( $request->get_param( 'mode' ) );
		}
		if ( $request->has_param( 'rule' ) && $request->has_param( 'enabled' ) ) {
			if ( ! $firewall->set_rule( $request->get_param( 'rule' ), (bool) $request->get_param( 'enabled' ) ) ) {
				return new WP_Error( 'pressbastion_unknown', __( 'Unknown rule.', 'pressbastion' ), array( 'status' => 404 ) );
			}
		}
		return $this->get_firewall();
	}

	public function get_firewall_log( WP_REST_Request $request ) {
		return rest_ensure_response(
			$this->plugin->firewall->query( $request->get_param( 'page' ), $request->get_param( 'per_page' ) )
		);
	}

	public function add_ip( WP_REST_Request $request ) {
		$result = $this->plugin->firewall->add_ip( $request->get_param( 'list' ), $request->get_param( 'value' ), $request->get_param( 'note' ) );
		return is_wp_error( $result ) ? $result : $this->get_firewall();
	}

	public function remove_ip( WP_REST_Request $request ) {
		$this->plugin->firewall->remove_ip( $request->get_param( 'list' ), $request->get_param( 'value' ) );
		return $this->get_firewall();
	}

	public function get_settings() {
		$network = (array) $this->plugin->settings->get( 'network' );
		$seen    = array();
		foreach ( Ip::SOURCES as $source => $header ) {
			if ( '' !== $header ) {
				$seen[ $source ] = isset( $_SERVER[ $header ] ) && '' !== $_SERVER[ $header ];
			}
		}
		return rest_ensure_response(
			array(
				'network' => array(
					'ip_source'       => isset( Ip::SOURCES[ $network['ip_source'] ] ) ? $network['ip_source'] : 'remote_addr',
					'trusted_proxies' => array_values( (array) $network['trusted_proxies'] ),
					'remote'          => Ip::remote(),
					'current'         => Ip::current(),
					'headers_seen'    => $seen,
				),
				'alerts'  => $this->plugin->alerts->config(),
			)
		);
	}

	public function set_settings( WP_REST_Request $request ) {
		$network = $request->get_param( 'network' );
		if ( is_array( $network ) ) {
			if ( isset( $network['ip_source'] ) && isset( Ip::SOURCES[ $network['ip_source'] ] ) ) {
				$this->plugin->settings->set( 'network', 'ip_source', $network['ip_source'] );
			}
			if ( isset( $network['trusted_proxies'] ) && is_array( $network['trusted_proxies'] ) ) {
				$clean = array();
				foreach ( array_slice( $network['trusted_proxies'], 0, 100 ) as $entry ) {
					$entry = Ip::normalise_entry( is_string( $entry ) ? $entry : '' );
					if ( '' === $entry ) {
						return new WP_Error( 'pressbastion_bad_ip', __( 'One of the proxy addresses is not a valid IP address or range.', 'pressbastion' ), array( 'status' => 400 ) );
					}
					$clean[] = $entry;
				}
				$this->plugin->settings->set( 'network', 'trusted_proxies', array_values( array_unique( $clean ) ) );
			}
			Ip::reset();
		}

		$alerts = $request->get_param( 'alerts' );
		if ( is_array( $alerts ) ) {
			$this->plugin->alerts->update( $alerts );
		}

		return $this->get_settings();
	}
}
