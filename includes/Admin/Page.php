<?php
/**
 * Admin screens. Each prints one root element; the app in admin/build
 * renders everything inside it.
 *
 * - PressBastion (administrators): the full app.
 * - Users > Two-factor login (everyone who can sign in to the dashboard):
 *   two-factor set-up for the person's own account.
 *
 * @package PressBastion
 */

namespace PressBastion\Admin;

use PressBastion\Modules\TwoFactor;
use PressBastion\Plugin;

defined( 'ABSPATH' ) || exit;

class Page {

	const SLUG = 'pressbastion';

	/** @var Plugin */
	private $plugin;

	/** @var string */
	private $hook = '';

	/** @var string */
	private $account_hook = '';

	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	public function register() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( PRESSBASTION_FILE ), array( $this, 'action_links' ) );
	}

	public function menu() {
		$this->hook = (string) add_menu_page(
			__( 'PressBastion', 'pressbastion' ),
			__( 'PressBastion', 'pressbastion' ),
			'manage_options',
			self::SLUG,
			array( $this, 'render' ),
			'dashicons-shield',
			81
		);

		if ( ! $this->plugin->twofactor->overridden() ) {
			$this->account_hook = (string) add_users_page(
				__( 'Two-factor login', 'pressbastion' ),
				__( 'Two-factor login', 'pressbastion' ),
				'read',
				TwoFactor::PAGE,
				array( $this, 'render_account' )
			);
		}
	}

	public function render() {
		echo '<div id="pressbastion-root"></div>';
	}

	public function render_account() {
		echo '<div id="pressbastion-account-root"></div>';
	}

	public function action_links( $links ) {
		array_unshift(
			$links,
			sprintf( '<a href="%s">%s</a>', esc_url( admin_url( 'admin.php?page=' . self::SLUG ) ), esc_html__( 'Open', 'pressbastion' ) )
		);
		// One quiet link for sites without a licence. No notices outside PressBastion's own screens.
		if ( ! \PressBastion\Plugin::instance()->licence->is_pro() ) {
			$links[] = sprintf( '<a href="%s" target="_blank" rel="noopener noreferrer"><strong>%s</strong></a>', esc_url( 'https://pressbastion.com/#pricing' ), esc_html__( 'Get Pro', 'pressbastion' ) );
		}
		return $links;
	}

	public function assets( $hook ) {
		if ( '' === $hook || ( $hook !== $this->hook && $hook !== $this->account_hook ) ) {
			return;
		}

		$asset_file = PRESSBASTION_DIR . 'admin/build/index.asset.php';
		if ( ! is_readable( $asset_file ) ) {
			return;
		}
		$asset = require $asset_file;

		wp_enqueue_script(
			'pressbastion-admin',
			PRESSBASTION_URL . 'admin/build/index.js',
			$asset['dependencies'],
			$asset['version'],
			true
		);
		wp_enqueue_style(
			'pressbastion-admin',
			PRESSBASTION_URL . 'admin/build/index.css',
			array( 'wp-components' ),
			$asset['version']
		);
		wp_style_add_data( 'pressbastion-admin', 'rtl', 'replace' );
		wp_set_script_translations( 'pressbastion-admin', 'pressbastion' );

		wp_add_inline_script(
			'pressbastion-admin',
			'window.pressBastion = ' . wp_json_encode(
				array(
					'version' => PRESSBASTION_VERSION,
					'proUrl'  => 'https://pressbastion.com/#pricing',
					'pro'     => \PressBastion\Plugin::instance()->licence->is_pro(),
				)
			) . ';',
			'before'
		);
	}
}
