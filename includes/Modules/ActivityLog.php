<?php
/**
 * Activity log: one small table with enforced retention.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Plugin;
use PressBastion\Settings;
use PressBastion\Support\Ip;

defined( 'ABSPATH' ) || exit;

class ActivityLog {

	/** @var Settings */
	private $settings;

	public function __construct( Settings $settings ) {
		$this->settings = $settings;
	}

	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'pressbastion_log';
	}

	public static function install() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$table   = self::table();
		$charset = $wpdb->get_charset_collate();

		dbDelta(
			"CREATE TABLE {$table} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				created_at datetime NOT NULL,
				event varchar(64) NOT NULL,
				severity varchar(16) NOT NULL DEFAULT 'info',
				user_id bigint(20) unsigned NOT NULL DEFAULT 0,
				ip varchar(45) NOT NULL DEFAULT '',
				message text NOT NULL,
				PRIMARY KEY  (id),
				KEY created_at (created_at),
				KEY event (event)
			) {$charset};"
		);
	}

	public function register() {
		add_action( 'wp_login', array( $this, 'on_login' ), 10, 2 );
		add_action( 'wp_login_failed', array( $this, 'on_login_failed' ), 20, 2 );
		add_action( 'activated_plugin', array( $this, 'on_plugin_activated' ) );
		add_action( 'deactivated_plugin', array( $this, 'on_plugin_deactivated' ) );
		add_action( 'user_register', array( $this, 'on_user_register' ) );
		add_action( 'set_user_role', array( $this, 'on_role_change' ), 10, 3 );
		add_action( Plugin::CRON_HOOK, array( $this, 'purge' ) );
	}

	/**
	 * Write one entry.
	 *
	 * @param string $event    Machine name, e.g. login_failed.
	 * @param string $severity info, notice or warning.
	 * @param string $message  Human-readable line. Stored as plain text.
	 * @param int    $user_id  Acting user, or 0.
	 */
	public function add( $event, $severity, $message, $user_id = 0 ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			self::table(),
			array(
				'created_at' => gmdate( 'Y-m-d H:i:s' ),
				'event'      => substr( sanitize_key( $event ), 0, 64 ),
				'severity'   => in_array( $severity, array( 'info', 'notice', 'warning' ), true ) ? $severity : 'info',
				'user_id'    => absint( $user_id ),
				'ip'         => Ip::current(),
				'message'    => wp_strip_all_tags( (string) $message ),
			),
			array( '%s', '%s', '%s', '%d', '%s', '%s' )
		);

		/**
		 * Fires after an entry is written to the activity log.
		 *
		 * @param string $event    Machine name.
		 * @param string $severity info, notice or warning.
		 * @param string $message  Human-readable line.
		 */
		do_action( 'pressbastion_event', $event, $severity, wp_strip_all_tags( (string) $message ) );
	}

	/**
	 * @return array{items: array, total: int}
	 */
	public function query( $page = 1, $per_page = 20 ) {
		global $wpdb;

		$table    = self::table();
		$per_page = max( 1, min( 100, (int) $per_page ) );
		$offset   = ( max( 1, (int) $page ) - 1 ) * $per_page;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
		$rows  = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, created_at, event, severity, user_id, ip, message FROM %i ORDER BY id DESC LIMIT %d OFFSET %d',
				$table,
				$per_page,
				$offset
			),
			ARRAY_A
		);
		// phpcs:enable

		$items = array();
		foreach ( (array) $rows as $row ) {
			$user    = $row['user_id'] ? get_userdata( (int) $row['user_id'] ) : false;
			$items[] = array(
				'id'       => (int) $row['id'],
				'time'     => mysql_to_rfc3339( $row['created_at'] ) . 'Z',
				'event'    => $row['event'],
				'severity' => $row['severity'],
				'user'     => $user ? $user->user_login : '',
				'ip'       => $row['ip'],
				'message'  => $row['message'],
			);
		}

		return array(
			'items' => $items,
			'total' => $total,
		);
	}

	public function purge() {
		global $wpdb;

		$days   = max( 1, (int) $this->settings->get( 'log', 'retention_days', 30 ) );
		$cutoff = gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS );
		$table  = self::table();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %s', $table, $cutoff ) );
	}

	public function on_login( $user_login, $user ) {
		$this->add(
			'login_success',
			'info',
			/* translators: %s: username */
			sprintf( __( '%s signed in.', 'pressbastion' ), $user_login ),
			$user->ID
		);
	}

	public function on_login_failed( $username, $error = null ) {
		// Lockouts and wrong two-factor codes are logged by their own modules; do not double up.
		if ( is_wp_error( $error ) && in_array( $error->get_error_code(), array( 'pressbastion_locked', 'pressbastion_2fa_failed' ), true ) ) {
			return;
		}
		$this->add(
			'login_failed',
			'notice',
			/* translators: %s: username that was tried */
			sprintf( __( 'Failed sign-in for "%s".', 'pressbastion' ), substr( sanitize_user( $username ), 0, 60 ) )
		);
	}

	public function on_plugin_activated( $plugin ) {
		/* translators: %s: plugin file path */
		$this->add( 'plugin_activated', 'notice', sprintf( __( 'Plugin activated: %s', 'pressbastion' ), $plugin ), get_current_user_id() );
	}

	public function on_plugin_deactivated( $plugin ) {
		/* translators: %s: plugin file path */
		$this->add( 'plugin_deactivated', 'notice', sprintf( __( 'Plugin deactivated: %s', 'pressbastion' ), $plugin ), get_current_user_id() );
	}

	public function on_user_register( $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		$is_admin = in_array( 'administrator', (array) $user->roles, true );
		$this->add(
			$is_admin ? 'admin_created' : 'user_created',
			$is_admin ? 'warning' : 'notice',
			$is_admin
				/* translators: %s: username */
				? sprintf( __( 'Administrator account created: %s', 'pressbastion' ), $user->user_login )
				/* translators: %s: username */
				: sprintf( __( 'User created: %s', 'pressbastion' ), $user->user_login ),
			get_current_user_id()
		);
	}

	public function on_role_change( $user_id, $role, $old_roles ) {
		// Fires on registration too; only record real changes.
		if ( empty( $old_roles ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		$this->add(
			'role_changed',
			'administrator' === $role ? 'warning' : 'notice',
			/* translators: 1: username, 2: new role */
			sprintf( __( 'Role for %1$s changed to %2$s.', 'pressbastion' ), $user->user_login, $role ),
			get_current_user_id()
		);
	}
}
