<?php
/**
 * Plugin Name:       PressBastion
 * Description:       Firewall, malware scanner, vulnerability checks, two-factor login, rate limiting and hardening in one light security plugin.
 * Version:           0.9.7
 * Requires at least: 6.4
 * Requires PHP:      7.4
 * Author:            PressBastion
 * Author URI:        https://pressbastion.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       pressbastion
 *
 * @package PressBastion
 */

defined( 'ABSPATH' ) || exit;

define( 'PRESSBASTION_VERSION', '0.9.7' );
define( 'PRESSBASTION_FILE', __FILE__ );
define( 'PRESSBASTION_DIR', plugin_dir_path( __FILE__ ) );
define( 'PRESSBASTION_URL', plugin_dir_url( __FILE__ ) );

/*
 * Autoloader: PressBastion\Modules\Hardening => includes/Modules/Hardening.php
 */
spl_autoload_register(
	static function ( $class ) {
		$prefix = 'PressBastion\\';
		if ( 0 !== strpos( $class, $prefix ) ) {
			return;
		}
		$relative = str_replace( '\\', '/', substr( $class, strlen( $prefix ) ) );
		$path     = PRESSBASTION_DIR . 'includes/' . $relative . '.php';
		if ( is_readable( $path ) ) {
			require $path;
		}
	}
);

register_activation_hook( __FILE__, array( 'PressBastion\\Plugin', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'PressBastion\\Plugin', 'deactivate' ) );

add_action(
	'plugins_loaded',
	static function () {
		PressBastion\Plugin::instance()->boot();
	},
	1
);
