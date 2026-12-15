<?php
/**
 * Plugin bootstrap.
 *
 * @package PressBastion
 */

namespace PressBastion;

use PressBastion\Admin\Page;
use PressBastion\Modules\ActivityLog;
use PressBastion\Modules\Alerts;
use PressBastion\Modules\Firewall;
use PressBastion\Modules\Hardening;
use PressBastion\Modules\Feed;
use PressBastion\Modules\Integrity;
use PressBastion\Modules\Licence;
use PressBastion\Modules\LoginProtection;
use PressBastion\Modules\Scanner;
use PressBastion\Modules\Traffic;
use PressBastion\Modules\Vulns;
use PressBastion\Modules\Sharing;
use PressBastion\Modules\TwoFactor;
use PressBastion\Rest\Controller;

defined( 'ABSPATH' ) || exit;

final class Plugin {

	const DB_VERSION        = '3';
	const DB_VERSION_OPTION = 'pressbastion_db_version';
	const CRON_HOOK         = 'pressbastion_daily';

	/** @var Plugin|null */
	private static $instance = null;

	/** @var Settings */
	public $settings;

	/** @var ActivityLog */
	public $log;

	/** @var Hardening */
	public $hardening;

	/** @var LoginProtection */
	public $login;

	/** @var TwoFactor */
	public $twofactor;

	/** @var Licence */
	public $licence;

	/** @var Integrity */
	public $integrity;

	/** @var Feed */
	public $feed;

	/** @var Sharing */
	public $sharing;

	/** @var Scanner */
	public $scanner;

	/** @var Vulns */
	public $vulns;

	/** @var Traffic */
	public $traffic;

	/** @var Firewall */
	public $firewall;

	/** @var Alerts */
	public $alerts;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function boot() {
		$this->settings  = new Settings();
		$this->log       = new ActivityLog( $this->settings );
		$this->hardening = new Hardening( $this->settings, $this->log );
		$this->login     = new LoginProtection( $this->settings, $this->log );
		$this->twofactor = new TwoFactor( $this->settings, $this->log, $this->login );
		$this->firewall  = new Firewall( $this->settings, $this->log );
		$this->alerts    = new Alerts( $this->settings );
		$this->integrity = new Integrity( $this->log );
		$this->licence   = new Licence( $this->log, $this->integrity );
		$this->feed      = new Feed( $this->settings, $this->licence );
		$this->sharing   = new Sharing( $this->settings, $this->licence );
		$this->scanner   = new Scanner( $this->settings, $this->log, $this->integrity );
		$this->vulns     = new Vulns( $this->settings, $this->licence, $this->log );
		$this->traffic   = new Traffic( $this->settings, $this->log, $this->firewall );

		// Create or upgrade the tables when the schema version changes.
		if ( get_option( self::DB_VERSION_OPTION ) !== self::DB_VERSION ) {
			self::install_tables();
		}

		$this->log->register();
		$this->alerts->register();

		// The firewall checks the request here, before anything else acts on it.
		$this->feed->register();
		$this->sharing->register();
		$this->scanner->register();
		$this->vulns->register();
		// Present only in the download from pressbastion.com; the WordPress.org copy is updated by WordPress.org.
		if ( class_exists( '\\PressBastion\\Modules\\Updater' ) ) {
			( new \PressBastion\Modules\Updater( $this->licence ) )->register();
		}
		$this->traffic->register();
		$this->firewall->register();

		$this->hardening->register();
		$this->login->register();
		$this->twofactor->register();
		$this->licence->register();
		$this->integrity->register();

		add_action( 'rest_api_init', array( new Controller( $this ), 'register_routes' ) );

		if ( is_admin() ) {
			( new Page( $this ) )->register();
		}

		/**
		 * Fires once PressBastion has loaded. Add-ons hook in here.
		 *
		 * @param Plugin $plugin The plugin instance.
		 */
		do_action( 'pressbastion_loaded', $this );
	}

	private static function install_tables() {
		ActivityLog::install();
		Firewall::install();
		Traffic::install();
		update_option( self::DB_VERSION_OPTION, self::DB_VERSION, false );
	}

	public static function activate() {
		self::install_tables();
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
	}

	public static function deactivate() {
		wp_clear_scheduled_hook( self::CRON_HOOK );
		wp_clear_scheduled_hook( Sharing::CRON_HOOK );
		wp_clear_scheduled_hook( Scanner::CRON_HOOK );
		wp_clear_scheduled_hook( Scanner::CONTINUE );
		wp_clear_scheduled_hook( Vulns::REFRESH );
	}

	/**
	 * Share of recommended protections that are switched on, 0 to 100.
	 */
	public function score() {
		$total = 0;
		$on    = 0;
		foreach ( $this->hardening->items() as $item ) {
			if ( empty( $item['recommended'] ) ) {
				continue;
			}
			++$total;
			if ( $item['enabled'] ) {
				++$on;
			}
		}
		++$total;
		if ( $this->login->is_enabled() ) {
			++$on;
		}
		++$total;
		if ( $this->firewall->is_active() ) {
			++$on;
		}
		// Every administrator signs in with a second factor.
		++$total;
		$coverage = $this->twofactor->coverage();
		if ( ! $this->twofactor->overridden() && $coverage['admins'] > 0 && $coverage['admins_on'] === $coverage['admins'] ) {
			++$on;
		}
		return (int) round( 100 * $on / max( 1, $total ) );
	}
}
