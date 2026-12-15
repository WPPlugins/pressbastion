<?php
/**
 * Firewall: inspects each request against the rule set and, in blocking mode,
 * refuses the ones that match.
 *
 * Shut yourself out? Add this line to wp-config.php, fix the setting, then
 * remove it:
 *
 *     define( 'PRESSBASTION_DISABLE_FIREWALL', true );
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Plugin;
use PressBastion\Settings;
use PressBastion\Support\Ip;
use WP_Error;

defined( 'ABSPATH' ) || exit;

class Firewall {

	const MODES       = array( 'off', 'learning', 'blocking' );
	const MAX_VALUES  = 300;
	const MAX_LENGTH  = 8192;
	const MAX_BODY    = 262144;
	const MAX_ENTRIES = 500;
	const MAX_ROWS    = 20000;

	/** @var Settings */
	private $settings;

	/** @var ActivityLog */
	private $log;

	/** @var array|null */
	private $rules = null;

	public function __construct( Settings $settings, ActivityLog $log ) {
		$this->settings = $settings;
		$this->log      = $log;
	}

	// ---------------------------------------------------------------------
	// Storage
	// ---------------------------------------------------------------------

	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'pressbastion_firewall';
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
				ip varchar(45) NOT NULL DEFAULT '',
				rule_id varchar(40) NOT NULL,
				action varchar(10) NOT NULL,
				method varchar(10) NOT NULL DEFAULT '',
				uri varchar(255) NOT NULL DEFAULT '',
				param varchar(100) NOT NULL DEFAULT '',
				excerpt varchar(255) NOT NULL DEFAULT '',
				user_agent varchar(255) NOT NULL DEFAULT '',
				PRIMARY KEY  (id),
				KEY created_at (created_at),
				KEY ip (ip)
			) {$charset};"
		);
	}

	// ---------------------------------------------------------------------
	// Settings
	// ---------------------------------------------------------------------

	public function overridden() {
		return defined( 'PRESSBASTION_DISABLE_FIREWALL' ) && PRESSBASTION_DISABLE_FIREWALL;
	}

	public function mode() {
		$mode = (string) $this->settings->get( 'firewall', 'mode', 'learning' );
		return in_array( $mode, self::MODES, true ) ? $mode : 'learning';
	}

	public function is_active() {
		return ! $this->overridden() && 'off' !== $this->mode();
	}

	public function set_mode( $mode ) {
		if ( ! in_array( $mode, self::MODES, true ) || $mode === $this->mode() ) {
			return;
		}
		$this->settings->set( 'firewall', 'mode', $mode );
		$this->log->add(
			'firewall_mode',
			'off' === $mode ? 'warning' : 'info',
			/* translators: %s: firewall mode */
			sprintf( __( 'Firewall mode set to %s.', 'pressbastion' ), $mode ),
			get_current_user_id()
		);
	}

	/** Raw rules: id, category, targets, pattern. */
	public function rules() {
		if ( null === $this->rules ) {
			$rules = require PRESSBASTION_DIR . 'includes/Firewall/rules.php';

			/**
			 * Filters the firewall rule set. Each rule needs id, category,
			 * targets and pattern.
			 *
			 * @param array $rules Rules.
			 */
			$this->rules = (array) apply_filters( 'pressbastion_firewall_rules', $rules );
		}
		return $this->rules;
	}

	private function disabled_rules() {
		return array_values( array_filter( (array) $this->settings->get( 'firewall', 'disabled_rules', array() ), 'is_string' ) );
	}

	public function set_rule( $id, $enabled ) {
		$known = wp_list_pluck( $this->rules(), 'id' );
		if ( ! in_array( $id, $known, true ) ) {
			return false;
		}
		$disabled = array_diff( $this->disabled_rules(), array( $id ) );
		if ( ! $enabled ) {
			$disabled[] = $id;
		}
		$this->settings->set( 'firewall', 'disabled_rules', array_values( $disabled ) );
		$this->log->add(
			'firewall_rule',
			$enabled ? 'info' : 'warning',
			sprintf(
				/* translators: 1: rule id, 2: on or off */
				__( 'Firewall rule %1$s switched %2$s.', 'pressbastion' ),
				$id,
				$enabled ? __( 'on', 'pressbastion' ) : __( 'off', 'pressbastion' )
			),
			get_current_user_id()
		);
		return true;
	}

	/** Titles and descriptions, translated on demand. */
	public function labels() {
		$labels = array(
			'sqli-union' => array(
				__( 'SQL injection: UNION SELECT', 'pressbastion' ),
				__( 'Stops attempts to read other database tables by appending a second query.', 'pressbastion' ),
			),
			'sqli-timing' => array(
				__( 'SQL injection: timing and file functions', 'pressbastion' ),
				__( 'Stops database functions used to probe for injection or read files from the server.', 'pressbastion' ),
			),
			'sqli-schema' => array(
				__( 'SQL injection: database structure', 'pressbastion' ),
				__( 'Stops queries that list your tables or read the WordPress users table.', 'pressbastion' ),
			),
			'sqli-tautology' => array(
				__( 'SQL injection: always-true condition', 'pressbastion' ),
				__( 'Stops the classic quote-then-condition pattern used to bypass a check.', 'pressbastion' ),
			),
			'xss-script' => array(
				__( 'Cross-site scripting: script tags', 'pressbastion' ),
				__( 'Stops script tags being submitted by visitors who are not editors.', 'pressbastion' ),
			),
			'xss-handler' => array(
				__( 'Cross-site scripting: event handlers and script links', 'pressbastion' ),
				__( 'Stops HTML that runs script through an event attribute or a javascript: address.', 'pressbastion' ),
			),
			'lfi-traversal' => array(
				__( 'File access: directory traversal', 'pressbastion' ),
				__( 'Stops paths that climb out of the web folder to reach system or configuration files.', 'pressbastion' ),
			),
			'rfi-wrapper' => array(
				__( 'File access: PHP stream wrappers', 'pressbastion' ),
				__( 'Stops addresses such as php:// and phar:// that make PHP read or run something it should not.', 'pressbastion' ),
			),
			'rce-php' => array(
				__( 'Code injection: PHP code', 'pressbastion' ),
				__( 'Stops PHP opening tags and calls that run encoded code.', 'pressbastion' ),
			),
			'rce-command' => array(
				__( 'Code injection: shell commands', 'pressbastion' ),
				__( 'Stops shell commands chained on to a value, such as downloading and running a file.', 'pressbastion' ),
			),
			'upload-php' => array(
				__( 'Upload of a PHP file', 'pressbastion' ),
				__( 'Stops visitors who are not editors from uploading files that the server could run.', 'pressbastion' ),
			),
			'ua-scanner' => array(
				__( 'Known attack tools', 'pressbastion' ),
				__( 'Stops requests that announce themselves as a vulnerability scanner or exploitation tool.', 'pressbastion' ),
			),
			'probe-secrets' => array(
				__( 'Probing for secret files', 'pressbastion' ),
				__( 'Refuses requests hunting for repository folders, environment files and database dumps. It cannot hide a file that really exists at that address; remove those.', 'pressbastion' ),
			),
			'blocklist' => array(
				__( 'Blocked address', 'pressbastion' ),
				__( 'The request came from an address on your block list.', 'pressbastion' ),
			),
		);

		/**
		 * Filters the names and descriptions of firewall rules.
		 *
		 * @param array $labels Rule id => array( title, description ).
		 */
		return (array) apply_filters( 'pressbastion_firewall_labels', $labels );
	}

	public function rules_for_api() {
		$labels   = $this->labels();
		$disabled = $this->disabled_rules();
		$out      = array();
		foreach ( $this->rules() as $rule ) {
			$id    = $rule['id'];
			$out[] = array(
				'id'          => $id,
				'category'    => $rule['category'],
				'title'       => isset( $labels[ $id ] ) ? $labels[ $id ][0] : $id,
				'description' => isset( $labels[ $id ] ) ? $labels[ $id ][1] : '',
				'enabled'     => ! in_array( $id, $disabled, true ),
			);
		}
		return $out;
	}

	// ---------------------------------------------------------------------
	// Address lists
	// ---------------------------------------------------------------------

	public function ip_list( $list ) {
		$key     = 'allow' === $list ? 'allowlist' : 'blocklist';
		$entries = (array) $this->settings->get( 'firewall', $key, array() );
		return array_values(
			array_filter(
				$entries,
				static function ( $entry ) {
					return is_array( $entry ) && ! empty( $entry['value'] );
				}
			)
		);
	}

	/**
	 * @return true|WP_Error
	 */
	public function add_ip( $list, $value, $note = '' ) {
		$list  = 'allow' === $list ? 'allow' : 'block';
		$entry = Ip::normalise_entry( $value );
		if ( '' === $entry ) {
			return new WP_Error( 'pressbastion_bad_ip', __( 'Enter an IP address or a range such as 203.0.113.0/24.', 'pressbastion' ), array( 'status' => 400 ) );
		}
		if ( 'block' === $list && Ip::in_list( Ip::current(), array( $entry ) ) ) {
			return new WP_Error( 'pressbastion_self_block', __( 'That would block your own address.', 'pressbastion' ), array( 'status' => 400 ) );
		}

		$entries = $this->ip_list( $list );
		if ( in_array( $entry, wp_list_pluck( $entries, 'value' ), true ) ) {
			return new WP_Error( 'pressbastion_duplicate', __( 'That entry is already on the list.', 'pressbastion' ), array( 'status' => 400 ) );
		}
		if ( count( $entries ) >= self::MAX_ENTRIES ) {
			return new WP_Error( 'pressbastion_full', __( 'The list is full.', 'pressbastion' ), array( 'status' => 400 ) );
		}

		$entries[] = array(
			'value' => $entry,
			'note'  => substr( sanitize_text_field( $note ), 0, 100 ),
			'added' => gmdate( 'Y-m-d' ),
		);
		$this->settings->set( 'firewall', 'allow' === $list ? 'allowlist' : 'blocklist', $entries );
		$this->log->add(
			'ip_list',
			'notice',
			'allow' === $list
				/* translators: %s: IP address or range */
				? sprintf( __( '%s added to the allow list.', 'pressbastion' ), $entry )
				/* translators: %s: IP address or range */
				: sprintf( __( '%s added to the block list.', 'pressbastion' ), $entry ),
			get_current_user_id()
		);
		return true;
	}

	public function remove_ip( $list, $value ) {
		$list    = 'allow' === $list ? 'allow' : 'block';
		$entries = $this->ip_list( $list );
		$kept    = array_values(
			array_filter(
				$entries,
				static function ( $entry ) use ( $value ) {
					return $entry['value'] !== $value;
				}
			)
		);
		if ( count( $kept ) === count( $entries ) ) {
			return;
		}
		$this->settings->set( 'firewall', 'allow' === $list ? 'allowlist' : 'blocklist', $kept );
		$this->log->add(
			'ip_list',
			'notice',
			/* translators: %s: IP address or range */
			sprintf( __( '%s removed from an address list.', 'pressbastion' ), $value ),
			get_current_user_id()
		);
	}

	// ---------------------------------------------------------------------
	// Request handling
	// ---------------------------------------------------------------------

	public function register() {
		add_action( Plugin::CRON_HOOK, array( $this, 'purge' ) );
		$this->run();
	}

	/**
	 * Check the current request. Called once, as early as the plugin loads.
	 */
	public function run() {
		if ( $this->overridden() || 'cli' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}

		$ip = Ip::current();
		if ( '' !== $ip && Ip::in_list( $ip, $this->ip_list( 'allow' ) ) ) {
			return;
		}

		// The block list is an explicit instruction, so it applies in every mode.
		if ( '' !== $ip && Ip::in_list( $ip, $this->ip_list( 'block' ) ) ) {
			$key = 'pressbastion_blk_' . md5( $ip );
			if ( false === get_transient( $key ) ) {
				set_transient( $key, 1, HOUR_IN_SECONDS );
				$this->record( 'blocklist', 'blocked', '', '' );
			}
			$this->deny( 'Access from your address is not allowed.', '' );
		}

		/**
		 * Filters extra blocked addresses, such as the PressBastion blocklist.
		 * Signed-in editors are never refused by it, so a bad entry cannot lock the owner out.
		 *
		 * @param string[] $entries Addresses and CIDR ranges.
		 */
		$shared = (array) apply_filters( 'pressbastion_firewall_blocklist', array() );
		if ( '' !== $ip && $shared && Ip::in_list( $ip, $shared ) && ! $this->is_trusted_user() ) {
			$key = 'pressbastion_blk_' . md5( $ip );
			if ( false === get_transient( $key ) ) {
				set_transient( $key, 1, HOUR_IN_SECONDS );
				$this->record( 'feed-blocklist', 'blocked', '', '' );
			}
			$this->deny( 'Access from your address is not allowed.', '' );
		}

		$mode = $this->mode();
		if ( 'off' === $mode || $this->is_trusted_user() ) {
			return;
		}

		$hit = $this->inspect();
		if ( null === $hit ) {
			return;
		}

		$blocking = 'blocking' === $mode;
		$ref      = $this->record( $hit['rule'], $blocking ? 'blocked' : 'logged', $hit['param'], $hit['excerpt'] );

		/**
		 * Fires when a request matches a firewall rule.
		 *
		 * @param string $rule   Rule id.
		 * @param string $action "blocked" or "logged".
		 * @param string $ip     Visitor address.
		 */
		do_action( 'pressbastion_firewall_hit', $hit['rule'], $blocking ? 'blocked' : 'logged', $ip );

		if ( $blocking ) {
			$this->deny(
				'This request was blocked because it looked like an attack. If you were doing something ordinary, tell the site owner and quote the reference below.',
				$ref
			);
		}
	}

	/**
	 * Editors and above post HTML, code samples and SQL for a living. Their
	 * requests are not inspected; their accounts are protected by the login
	 * rules instead.
	 */
	private function is_trusted_user() {
		return function_exists( 'is_user_logged_in' ) && is_user_logged_in() && current_user_can( 'edit_posts' );
	}

	/**
	 * @return array{rule:string,param:string,excerpt:string}|null First match.
	 */
	public function inspect() {
		$disabled = $this->disabled_rules();
		$targets  = null;

		foreach ( $this->rules() as $rule ) {
			if ( in_array( $rule['id'], $disabled, true ) ) {
				continue;
			}
			if ( null === $targets ) {
				$targets = $this->targets();
			}
			foreach ( (array) $rule['targets'] as $target ) {
				if ( empty( $targets[ $target ] ) ) {
					continue;
				}
				foreach ( $targets[ $target ] as $name => $value ) {
					if ( 1 === preg_match( $rule['pattern'], $value, $m ) ) {
						return array(
							'rule'    => $rule['id'],
							'param'   => $target . ( is_string( $name ) ? ':' . $name : '' ),
							'excerpt' => $m[0],
						);
					}
				}
			}
		}
		return null;
	}

	/**
	 * Gather the strings to test, grouped by target. Runs before WordPress
	 * adds slashes to the superglobals, so values are read as sent.
	 */
	private function targets() {
		// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '';
		$path = (string) strtok( $uri, '?' );
		$ua   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) $_SERVER['HTTP_USER_AGENT'] : '';

		$args = array();
		$this->flatten( $_GET, 'get', $args );
		$this->flatten( $_POST, 'post', $args );

		$type = isset( $_SERVER['CONTENT_TYPE'] ) ? strtolower( (string) $_SERVER['CONTENT_TYPE'] ) : '';
		if ( false !== strpos( $type, 'json' ) ) {
			$body = (string) file_get_contents( 'php://input', false, null, 0, self::MAX_BODY );
			$json = json_decode( $body, true );
			if ( is_array( $json ) ) {
				$this->flatten( $json, 'json', $args );
			}
		}

		$files = array();
		if ( ! empty( $_FILES ) ) {
			array_walk_recursive(
				$_FILES,
				static function ( $value, $key ) use ( &$files ) {
					if ( 'name' === $key && is_string( $value ) && '' !== $value ) {
						$files[] = $value;
					}
				}
			);
			// Nested file fields put names under numeric keys of a "name" array.
			foreach ( $_FILES as $file ) {
				if ( isset( $file['name'] ) && is_array( $file['name'] ) ) {
					array_walk_recursive(
						$file['name'],
						static function ( $value ) use ( &$files ) {
							if ( is_string( $value ) && '' !== $value ) {
								$files[] = $value;
							}
						}
					);
				}
			}
		}
		// phpcs:enable

		return array(
			'args'  => $this->with_decoded( $args ),
			'uri'   => $this->with_decoded( array( 'uri' => $uri ) ),
			'path'  => $this->with_decoded( array( 'path' => $path ) ),
			'ua'    => array( 'ua' => substr( $ua, 0, self::MAX_LENGTH ) ),
			'files' => $files,
		);
	}

	/**
	 * Flatten nested request data to name => string, skipping password fields
	 * (a strong password can look like anything).
	 */
	private function flatten( $data, $prefix, array &$out, $depth = 0 ) {
		if ( ! is_array( $data ) || $depth > 5 ) {
			return;
		}
		foreach ( $data as $key => $value ) {
			if ( count( $out ) >= self::MAX_VALUES ) {
				return;
			}
			$name = $prefix . '.' . substr( (string) $key, 0, 60 );
			if ( is_array( $value ) ) {
				$this->flatten( $value, $name, $out, $depth + 1 );
				continue;
			}
			if ( ! is_string( $value ) || strlen( $value ) < 3 ) {
				continue;
			}
			if ( 1 === preg_match( '/^(?:pwd|pass\d?(?:-text)?|password\w*|user_pass|new_password)$/i', (string) $key ) ) {
				continue;
			}
			$out[ $name ] = substr( $value, 0, self::MAX_LENGTH );
		}
	}

	/**
	 * Add URL-decoded and entity-decoded forms, so an encoded attack is seen
	 * the way the application will eventually see it.
	 */
	private function with_decoded( array $values ) {
		$out = array();
		foreach ( $values as $name => $value ) {
			$value        = substr( (string) $value, 0, self::MAX_LENGTH );
			$out[ $name ] = $value;

			$once = rawurldecode( str_replace( '+', ' ', $value ) );
			if ( $once !== $value ) {
				$out[ $name . '~1' ] = $once;
				$twice               = rawurldecode( $once );
				if ( $twice !== $once ) {
					$out[ $name . '~2' ] = $twice;
				}
			}
			$entities = html_entity_decode( $once, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
			if ( $entities !== $once ) {
				$out[ $name . '~e' ] = $entities;
			}
		}
		return $out;
	}

	/**
	 * Write one firewall log row.
	 *
	 * @return string Reference shown to a blocked visitor.
	 */
	private function record( $rule, $action, $param, $excerpt ) {
		global $wpdb;

		// phpcs:disable WordPress.Security.ValidatedSanitizedInput
		$uri    = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '';
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? (string) $_SERVER['REQUEST_METHOD'] : '';
		$ua     = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) $_SERVER['HTTP_USER_AGENT'] : '';
		// phpcs:enable

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			self::table(),
			array(
				'created_at' => gmdate( 'Y-m-d H:i:s' ),
				'ip'         => Ip::current(),
				'rule_id'    => substr( $rule, 0, 40 ),
				'action'     => $action,
				'method'     => substr( preg_replace( '/[^A-Z]/', '', strtoupper( $method ) ), 0, 10 ),
				'uri'        => $this->clean( $uri, 255 ),
				'param'      => $this->clean( preg_replace( '/~[12e]$/', '', (string) $param ), 100 ),
				'excerpt'    => $this->clean( $excerpt, 120 ),
				'user_agent' => $this->clean( $ua, 255 ),
			),
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
		);

		return 'PB-' . (int) $wpdb->insert_id;
	}

	/** Plain, printable, valid UTF-8 text of a bounded length. */
	private function clean( $text, $length ) {
		$text = wp_check_invalid_utf8( (string) $text, true );
		$text = preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $text );
		return function_exists( 'mb_substr' ) ? mb_substr( (string) $text, 0, $length ) : substr( (string) $text, 0, $length );
	}

	/**
	 * Refuse the request. This runs before WordPress can load translations
	 * (doing so this early raises a notice), so the page is in plain English.
	 */
	private function deny( $message, $reference ) {
		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'X-Robots-Tag: noindex' );
		}
		echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>403</title></head>';
		echo '<body style="font-family:system-ui,sans-serif;max-width:560px;margin:15vh auto;padding:0 24px;color:#1d2321">';
		echo '<h1 style="font-size:22px">Request blocked</h1>';
		echo '<p>' . esc_html( $message ) . '</p>';
		if ( '' !== $reference ) {
			echo '<p style="color:#5c6661">Reference: ' . esc_html( $reference ) . '</p>';
		}
		echo '</body></html>';
		exit;
	}

	// ---------------------------------------------------------------------
	// Reporting
	// ---------------------------------------------------------------------

	/**
	 * @return array{items: array, total: int}
	 */
	public function query( $page = 1, $per_page = 20 ) {
		global $wpdb;

		$table    = self::table();
		$per_page = max( 1, min( 100, (int) $per_page ) );
		$offset   = ( max( 1, (int) $page ) - 1 ) * $per_page;
		$labels   = $this->labels();

		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
		$rows  = $wpdb->get_results(
			$wpdb->prepare( 'SELECT * FROM %i ORDER BY id DESC LIMIT %d OFFSET %d', $table, $per_page, $offset ),
			ARRAY_A
		);
		// phpcs:enable

		$items = array();
		foreach ( (array) $rows as $row ) {
			$items[] = array(
				'id'      => (int) $row['id'],
				'ref'     => 'PB-' . (int) $row['id'],
				'time'    => mysql_to_rfc3339( $row['created_at'] ) . 'Z',
				'ip'      => $row['ip'],
				'rule'    => $row['rule_id'],
				'title'   => isset( $labels[ $row['rule_id'] ] ) ? $labels[ $row['rule_id'] ][0] : $row['rule_id'],
				'action'  => $row['action'],
				'method'  => $row['method'],
				'uri'     => $row['uri'],
				'param'   => $row['param'],
				'excerpt' => $row['excerpt'],
				'agent'   => $row['user_agent'],
			);
		}

		return array(
			'items' => $items,
			'total' => $total,
		);
	}

	/** Counts for the last 24 hours. */
	public function stats() {
		global $wpdb;

		$table = self::table();
		$since = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT action, COUNT(*) AS total FROM %i WHERE created_at >= %s GROUP BY action', $table, $since ), ARRAY_A );

		$out = array(
			'blocked' => 0,
			'logged'  => 0,
		);
		foreach ( (array) $rows as $row ) {
			if ( isset( $out[ $row['action'] ] ) ) {
				$out[ $row['action'] ] = (int) $row['total'];
			}
		}
		return $out;
	}

	public function purge() {
		global $wpdb;

		$table  = self::table();
		$cutoff = gmdate( 'Y-m-d H:i:s', time() - 30 * DAY_IN_SECONDS );

		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %s', $table, $cutoff ) );

		$newest = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i', $table ) );
		if ( $newest > self::MAX_ROWS ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id <= %d', $table, $newest - self::MAX_ROWS ) );
		}
		// phpcs:enable
	}
}
