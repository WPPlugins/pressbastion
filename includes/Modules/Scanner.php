<?php
/**
 * Malware scanner.
 *
 * 1. WordPress core files are compared with the official checksums from
 *    WordPress.org: changed files and files that do not belong are reported.
 * 2. PHP files in the uploads folder are reported; nothing there should run.
 * 3. Plugins from WordPress.org are compared with the copies published there.
 * 4. Every other PHP file and .htaccess is searched for known malicious code.
 *
 * A scan runs in short steps, so it finishes on slow hosts and large sites.
 * It never changes a file by itself.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

use PressBastion\Settings;

defined( 'ABSPATH' ) || exit;

class Scanner {

	const OPTION       = 'pressbastion_scan';
	const QUEUE        = 'pressbastion_scan_queue';
	const IGNORED      = 'pressbastion_scan_ignored';
	const CRON_HOOK    = 'pressbastion_scan';
	const CONTINUE     = 'pressbastion_scan_continue';
	const MAX_FILES    = 150000;
	const MAX_FINDINGS = 500;
	const READ_BYTES   = 2097152;
	const SCHEDULES    = array( 'off', 'daily', 'weekly' );

	/** @var Settings */
	private $settings;

	/** @var ActivityLog */
	private $log;

	/** @var Integrity */
	private $integrity;

	public function __construct( Settings $settings, ActivityLog $log, Integrity $integrity ) {
		$this->settings  = $settings;
		$this->log       = $log;
		$this->integrity = $integrity;
	}

	public function register() {
		add_action( self::CRON_HOOK, array( $this, 'run_scheduled' ) );
		add_action( self::CONTINUE, array( $this, 'run_continue' ) );
		add_action( 'init', array( $this, 'schedule' ) );
	}

	public function schedule_setting() {
		// Off until the owner chooses a schedule: a scan asks WordPress.org for official file lists.
		$value = (string) $this->settings->get( 'scanner', 'schedule', 'off' );
		return in_array( $value, self::SCHEDULES, true ) ? $value : 'off';
	}

	/** Keep the WordPress schedule in step with the setting. */
	public function schedule() {
		$want = $this->schedule_setting();
		$have = wp_get_schedule( self::CRON_HOOK );
		if ( 'off' === $want ) {
			if ( false !== $have ) {
				wp_clear_scheduled_hook( self::CRON_HOOK );
			}
			return;
		}
		if ( $have !== $want ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
			wp_schedule_event( time() + HOUR_IN_SECONDS, $want, self::CRON_HOOK );
		}
	}

	public function set_schedule( $value ) {
		if ( in_array( $value, self::SCHEDULES, true ) ) {
			$this->settings->set( 'scanner', 'schedule', $value );
			$this->schedule();
		}
	}

	private function state() {
		$saved = get_option( self::OPTION );
		return ( is_array( $saved ) ? $saved : array() ) + array(
			'status'   => 'idle',
			'phase'    => '',
			'trigger'  => '',
			'started'  => 0,
			'updated'  => 0,
			'finished' => 0,
			'cursor'   => 0,
			'total'    => 0,
			'checked'  => 0,
			'core'     => '',
			'findings' => array(),
			'notes'    => array(),
		);
	}

	private function save( array $state ) {
		$state['updated'] = time();
		update_option( self::OPTION, $state, false );
	}

	private function ignored() {
		$saved = get_option( self::IGNORED );
		return is_array( $saved ) ? $saved : array();
	}

	/** Is a scan in progress (and not abandoned)? */
	public function running() {
		$state = $this->state();
		return 'running' === $state['status'] && time() - (int) $state['updated'] < HOUR_IN_SECONDS;
	}

	public function start( $trigger = 'manual' ) {
		if ( $this->running() ) {
			return;
		}
		delete_option( self::QUEUE );
		$this->save(
			array(
				'status'  => 'running',
				'phase'   => 'list',
				'trigger' => 'scheduled' === $trigger ? 'scheduled' : 'manual',
				'started' => time(),
			) + array_diff_key( $this->state(), array_flip( array( 'finished', 'cursor', 'total', 'checked', 'core', 'findings', 'notes' ) ) )
		);
	}

	public function cancel() {
		$state = $this->state();
		if ( 'running' === $state['status'] ) {
			delete_option( self::QUEUE );
			$state['status'] = 'idle';
			$state['phase']  = '';
			$this->save( $state );
		}
	}

	public function run_scheduled() {
		$this->start( 'scheduled' );
		$this->run_continue();
	}

	/** Work for up to about 40 seconds, then hand over to the next cron run. */
	public function run_continue() {
		$until = time() + 40;
		while ( $this->running() && time() < $until ) {
			$this->step( 8 );
		}
		if ( $this->running() && ! wp_next_scheduled( self::CONTINUE ) ) {
			wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::CONTINUE );
		}
	}

	/** Do one slice of work. */
	public function step( $seconds = 8 ) {
		$state = $this->state();
		if ( 'running' !== $state['status'] ) {
			return;
		}
		$deadline = microtime( true ) + max( 1, (int) $seconds );
		if ( 'list' === $state['phase'] ) {
			$state = $this->build_list( $state );
		} elseif ( 'core' === $state['phase'] ) {
			$state = $this->check_core( $state, $deadline );
		} elseif ( 'plugins' === $state['phase'] ) {
			$state = $this->check_plugins( $state, $deadline );
		} elseif ( 'files' === $state['phase'] ) {
			$state = $this->check_files( $state, $deadline );
		}
		if ( 'done' === $state['phase'] ) {
			$state = $this->finish( $state );
		}
		$this->save( $state );
	}

	/** One language build's official checksums: path => md5, or an empty array. */
	private function fetch_checksums( $locale ) {
		$response = wp_remote_get(
			'https://api.wordpress.org/core/checksums/1.0/?' . http_build_query(
				array(
					'version' => get_bloginfo( 'version' ),
					'locale'  => $locale,
				)
			),
			array( 'timeout' => 15 )
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return array();
		}
		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		return is_array( $body ) && ! empty( $body['checksums'] ) && is_array( $body['checksums'] ) ? $body['checksums'] : array();
	}

	/**
	 * Official checksums for this WordPress version.
	 *
	 * WordPress is released in several language builds that differ in a few
	 * files (version.php among them), and a site's language can be changed
	 * after it was installed. So the lists for the installed build, the site
	 * language and en_US are all fetched, and a file is original if it
	 * matches any of them.
	 *
	 * @return array{0: array, 1: array} The main list, and the other builds' lists.
	 */
	private function core_checksums() {
		$pre = apply_filters( 'pressbastion_core_checksums', null );
		if ( is_array( $pre ) ) {
			return array( $pre, (array) apply_filters( 'pressbastion_core_checksums_alt', array() ) );
		}
		$locales = array();
		if ( ! empty( $GLOBALS['wp_local_package'] ) && is_string( $GLOBALS['wp_local_package'] ) ) {
			$locales[] = $GLOBALS['wp_local_package'];
		}
		$locales[] = 'en_US';
		$locales[] = get_locale();
		$main      = array();
		$others    = array();
		foreach ( array_unique( $locales ) as $locale ) {
			$list = $this->fetch_checksums( $locale );
			if ( array() === $list ) {
				continue;
			}
			if ( array() === $main ) {
				$main = $list;
			} else {
				$others[] = $list;
			}
		}
		return array( $main, $others );
	}

	private static function is_code_name( $name ) {
		return 1 === preg_match( '/\.(?:php\d?|phtml|pht|phar|inc)$/i', $name ) || '.htaccess' === $name || '.user.ini' === $name;
	}

	/** Phase 1: list the files to look at and fetch the core checksums. */
	private function build_list( array $state ) {
		$root    = wp_normalize_path( ABSPATH );
		$content = trailingslashit( wp_normalize_path( WP_CONTENT_DIR ) );
		$uploads = trailingslashit( wp_normalize_path( (string) wp_get_upload_dir()['basedir'] ) );
		$own     = wp_normalize_path( PRESSBASTION_DIR );
		list( $core, $core_alt ) = $this->core_checksums();
		$notes   = array();
		if ( array() === $core ) {
			$notes[] = 'no_checksums';
		}

		// PressBastion's own files are trusted when they match the signed release.
		$integrity = $this->integrity->scan();
		$own_bad   = array_flip( array_merge( $integrity['changed'], $integrity['added'] ) );
		$own_ok    = ! empty( $integrity['verified'] );

		$queue    = array();
		$findings = array();
		$roots    = array( $root );
		if ( 0 !== strpos( $content, $root ) ) {
			$roots[] = $content;
		}
		$skip = array( 'node_modules', '.git', '.svn' );
		foreach ( $roots as $base ) {
			try {
				$walker = new \RecursiveIteratorIterator(
					new \RecursiveCallbackFilterIterator(
						new \RecursiveDirectoryIterator( $base, \FilesystemIterator::SKIP_DOTS ),
						static function ( $item ) use ( $skip ) {
							return ! ( $item->isDir() && ( $item->isLink() || in_array( $item->getFilename(), $skip, true ) ) );
						}
					),
					\RecursiveIteratorIterator::LEAVES_ONLY,
					\RecursiveIteratorIterator::CATCH_GET_CHILD
				);
				foreach ( $walker as $item ) {
					if ( ! $item->isFile() || $item->isLink() ) {
						continue;
					}
					$path = wp_normalize_path( $item->getPathname() );
					$rel  = 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path;
					$name = $item->getFilename();
					$in_core_dir = 0 === strpos( $rel, 'wp-admin/' ) || 0 === strpos( $rel, 'wp-includes/' );

					if ( isset( $core[ $rel ] ) && 0 !== strpos( $rel, 'wp-content/' ) ) {
						continue; // Checked against its checksum in the next phase.
					}
					if ( $in_core_dir && array() !== $core ) {
						if ( 'error_log' !== $name && '.htaccess' !== $name ) {
							$findings[] = $this->finding( $path, $rel, 'core_unknown', '', 'high', 0 );
						}
					}
					if ( ! self::is_code_name( $name ) ) {
						continue;
					}
					if ( $own_ok && 0 === strpos( $path, $own ) && ! isset( $own_bad[ substr( $path, strlen( $own ) ) ] ) ) {
						continue;
					}
					if ( count( $queue ) < self::MAX_FILES ) {
						$queue[] = $path;
					} elseif ( ! in_array( 'too_many', $notes, true ) ) {
						$notes[] = 'too_many';
					}
				}
			} catch ( \Exception $e ) {
				$notes[] = 'unreadable';
			}
		}

		// Plugins that live in their own folder can be compared with WordPress.org.
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins = array();
		foreach ( get_plugins() as $file => $plugin ) {
			$slug = dirname( $file );
			$dir  = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR . '/' . $slug ) );
			if ( '.' !== $slug && '' !== (string) $plugin['Version'] && $dir !== $own && ! is_link( untrailingslashit( $dir ) ) ) {
				$plugins[] = array( $slug, (string) $plugin['Version'], $dir, (string) $plugin['Name'] );
			}
		}

		update_option( self::QUEUE, array( 'files' => $queue, 'core' => $core, 'core_alt' => $core_alt, 'plugins' => $plugins, 'uploads' => $uploads ), false );
		$state['phase']    = array() === $core ? 'plugins' : 'core';
		$state['cursor']   = 0;
		$state['total']    = count( $queue ) + count( $core ) + count( $plugins );
		$state['checked']  = 0;
		$state['core']     = array() === $core ? '' : get_bloginfo( 'version' );
		$state['findings'] = array_slice( $findings, 0, self::MAX_FINDINGS );
		$state['notes']    = array_values( array_unique( $notes ) );
		return $state;
	}

	private function finding( $path, $rel, $kind, $signature, $severity, $line, $title = '' ) {
		$hash = is_readable( $path ) ? (string) hash_file( 'sha256', $path ) : '';
		return array(
			'id'        => substr( md5( $rel . '|' . $kind . '|' . $signature ), 0, 16 ),
			'path'      => $path,
			'file'      => $rel,
			'kind'      => $kind,
			'signature' => $signature,
			'title'     => $title,
			'severity'  => $severity,
			'line'      => (int) $line,
			'hash'      => $hash,
			'size'      => (int) @filesize( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			'modified'  => (int) @filemtime( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		);
	}

	/** Phase 2: compare core files with the official checksums. */
	private function check_core( array $state, $deadline ) {
		$queue = get_option( self::QUEUE );
		$core  = is_array( $queue ) && isset( $queue['core'] ) ? (array) $queue['core'] : array();
		$alts  = is_array( $queue ) && isset( $queue['core_alt'] ) ? (array) $queue['core_alt'] : array();
		$files = array_keys( $core );
		$root  = wp_normalize_path( ABSPATH );
		$count = count( $files );
		for ( $i = (int) $state['cursor']; $i < $count; $i++ ) {
			$rel = $files[ $i ];
			// Bundled themes and plugins are changed by updates; they are searched like any other code.
			$md5 = 0 !== strpos( $rel, 'wp-content/' ) && is_file( $root . $rel ) ? md5_file( $root . $rel ) : $core[ $rel ];
			if ( $md5 !== $core[ $rel ] ) {
				// Another language build's copy of this file is just as official.
				foreach ( $alts as $alt ) {
					if ( isset( $alt[ $rel ] ) && $alt[ $rel ] === $md5 ) {
						$md5 = $core[ $rel ];
						break;
					}
				}
			}
			if ( $md5 !== $core[ $rel ] ) {
				if ( count( $state['findings'] ) < self::MAX_FINDINGS ) {
					$state['findings'][] = $this->finding( $root . $rel, $rel, 'core_modified', '', 'high', 0 );
				}
			}
			++$state['checked'];
			if ( 0 === $i % 200 && microtime( true ) > $deadline ) {
				$state['cursor'] = $i + 1;
				return $state;
			}
		}
		$state['phase']  = 'plugins';
		$state['cursor'] = 0;
		return $state;
	}

	/**
	 * The official checksums for one plugin version: path => list of md5 values.
	 *
	 * @return array|null|false Null when WordPress.org does not know this plugin or version; false when it could not be reached.
	 */
	private function plugin_checksums( $slug, $version ) {
		$pre = apply_filters( 'pressbastion_plugin_checksums', null, $slug, $version );
		if ( is_array( $pre ) || false === $pre ) {
			return $pre;
		}
		$response = wp_remote_get( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', array( 'timeout' => 10 ) );
		if ( is_wp_error( $response ) ) {
			return false;
		}
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}
		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $body ) || empty( $body['files'] ) || ! is_array( $body['files'] ) ) {
			return null;
		}
		$out = array();
		foreach ( $body['files'] as $path => $sums ) {
			if ( is_array( $sums ) && isset( $sums['md5'] ) ) {
				$out[ (string) $path ] = array_map( 'strval', (array) $sums['md5'] );
			}
		}
		return $out;
	}

	/** Phase 3: compare WordPress.org plugins with the published copies. */
	private function check_plugins( array $state, $deadline ) {
		$queue   = get_option( self::QUEUE );
		$plugins = is_array( $queue ) && isset( $queue['plugins'] ) ? (array) $queue['plugins'] : array();
		$root    = wp_normalize_path( ABSPATH );
		$count   = count( $plugins );
		for ( $i = (int) $state['cursor']; $i < $count; $i++ ) {
			list( $slug, $version, $dir, $name ) = $plugins[ $i ];
			$sums = $this->plugin_checksums( $slug, $version );
			if ( false === $sums ) {
				if ( ! in_array( 'no_plugin_checksums', $state['notes'], true ) ) {
					$state['notes'][] = 'no_plugin_checksums';
				}
			} elseif ( is_array( $sums ) ) {
				foreach ( $sums as $rel => $md5s ) {
					$path = $dir . ltrim( wp_normalize_path( $rel ), '/' );
					// Readme files are edited by translators and hosts; a change there is not a threat.
					if ( false !== strpos( $rel, '..' ) || 1 === preg_match( '/^readme\.(txt|md)$/i', $rel ) || ! is_file( $path ) ) {
						continue;
					}
					if ( ! in_array( md5_file( $path ), $md5s, true ) && count( $state['findings'] ) < self::MAX_FINDINGS ) {
						$state['findings'][] = $this->finding( $path, 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path, 'plugin_modified', '', 'high', 0, $name );
					}
				}
			}
			++$state['checked'];
			if ( microtime( true ) > $deadline ) {
				$state['cursor'] = $i + 1;
				return $state;
			}
		}
		$state['phase']  = 'files';
		$state['cursor'] = 0;
		return $state;
	}

	/** All signatures: built in, plus any delivered by rule updates. */
	public function signatures() {
		$all = array();
		foreach ( (array) apply_filters( 'pressbastion_scan_signatures', Signatures::builtin() ) as $sig ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Testing whether the pattern compiles.
			if ( is_array( $sig ) && isset( $sig['id'], $sig['pattern'] ) && false !== @preg_match( $sig['pattern'], '' ) ) {
				$all[] = $sig + array(
					'title'    => $sig['id'],
					'severity' => 'high',
				);
			}
		}
		return $all;
	}

	/** Phase 4: search files for malicious code. */
	private function check_files( array $state, $deadline ) {
		$queue   = get_option( self::QUEUE );
		$files   = is_array( $queue ) && isset( $queue['files'] ) ? (array) $queue['files'] : array();
		$uploads = is_array( $queue ) && isset( $queue['uploads'] ) ? (string) $queue['uploads'] : '';
		$root    = wp_normalize_path( ABSPATH );
		$sigs    = $this->signatures();
		$count   = count( $files );
		for ( $i = (int) $state['cursor']; $i < $count; $i++ ) {
			$path = $files[ $i ];
			++$state['checked'];
			if ( is_file( $path ) && is_readable( $path ) && count( $state['findings'] ) < self::MAX_FINDINGS ) {
				$rel  = 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path;
				$code = (string) file_get_contents( $path, false, null, 0, self::READ_BYTES );
				$hit  = null;
				foreach ( $sigs as $sig ) {
					if ( 1 === preg_match( $sig['pattern'], $code, $m, PREG_OFFSET_CAPTURE ) ) {
						$hit = $this->finding( $path, $rel, 'signature', $sig['id'], 'medium' === $sig['severity'] ? 'medium' : 'high', 1 + substr_count( $code, "\n", 0, (int) $m[0][1] ), (string) $sig['title'] );
						break;
					}
				}
				$is_php = 1 === preg_match( '/\.(?:php\d?|phtml|pht|phar)$/i', $path );
				if ( null === $hit && $is_php && '' !== $uploads && 0 === strpos( $path, $uploads ) ) {
					// An empty placeholder ("Silence is golden") is harmless.
					$bare = trim( (string) preg_replace( '~/\*.*?\*/|//[^\n]*|#[^\n]*~s', '', $code ) );
					if ( '<?php' !== $bare && '' !== $bare ) {
						$hit = $this->finding( $path, $rel, 'php_in_uploads', '', 'medium', 0 );
					}
				}
				if ( null !== $hit ) {
					$state['findings'][] = $hit;
				}
			}
			if ( microtime( true ) > $deadline ) {
				$state['cursor'] = $i + 1;
				return $state;
			}
		}
		$state['phase'] = 'done';
		return $state;
	}

	private function finish( array $state ) {
		delete_option( self::QUEUE );
		$state['status']   = 'done';
		$state['phase']    = '';
		$state['finished'] = time();

		// Ignored findings stay ignored only while the file is unchanged.
		$ignored = $this->ignored();
		$open    = 0;
		foreach ( $state['findings'] as $finding ) {
			if ( ! isset( $ignored[ $finding['id'] ] ) || $ignored[ $finding['id'] ] !== $finding['hash'] ) {
				++$open;
			}
		}
		if ( $open > 0 ) {
			$first = '';
			foreach ( $state['findings'] as $finding ) {
				if ( ! isset( $ignored[ $finding['id'] ] ) || $ignored[ $finding['id'] ] !== $finding['hash'] ) {
					$first = $finding['file'];
					break;
				}
			}
			$this->log->add(
				'scan_found',
				'warning',
				sprintf(
					/* translators: 1: number of files, 2: a file name */
					__( 'The malware scan found %1$d file(s) that need a look, including %2$s. Open PressBastion > Scanner.', 'pressbastion' ),
					$open,
					$first
				)
			);
		} else {
			$this->log->add(
				'scan_clean',
				'info',
				sprintf(
					/* translators: %d: number of files */
					__( 'Malware scan finished: %d files checked, nothing found.', 'pressbastion' ),
					(int) $state['checked']
				)
			);
		}
		return $state;
	}

	private function find( $id ) {
		foreach ( $this->state()['findings'] as $index => $finding ) {
			if ( $finding['id'] === $id ) {
				return array( $index, $finding );
			}
		}
		return null;
	}

	public function ignore( $id, $on ) {
		$found = $this->find( $id );
		if ( null === $found ) {
			return new \WP_Error( 'pressbastion_scan_gone', __( 'That result is no longer in the list. Run the scan again.', 'pressbastion' ) );
		}
		$ignored = $this->ignored();
		if ( $on ) {
			$ignored[ $id ] = $found[1]['hash'];
		} else {
			unset( $ignored[ $id ] );
		}
		update_option( self::IGNORED, $ignored, false );
		return true;
	}

	public static function can_delete( array $finding ) {
		if ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) {
			return false;
		}
		if ( 'core_unknown' === $finding['kind'] || 'php_in_uploads' === $finding['kind'] ) {
			return true;
		}
		$uploads = trailingslashit( wp_normalize_path( (string) wp_get_upload_dir()['basedir'] ) );
		return 'signature' === $finding['kind'] && 0 === strpos( $finding['path'], $uploads );
	}

	public function delete( $id ) {
		$found = $this->find( $id );
		if ( null === $found ) {
			return new \WP_Error( 'pressbastion_scan_gone', __( 'That result is no longer in the list. Run the scan again.', 'pressbastion' ) );
		}
		list( $index, $finding ) = $found;
		if ( ! self::can_delete( $finding ) ) {
			return new \WP_Error( 'pressbastion_scan_keep', __( 'PressBastion does not delete this kind of file, because the site may need it. Replace it with a clean copy instead.', 'pressbastion' ) );
		}
		$path = $finding['path'];
		if ( is_file( $path ) ) {
			if ( is_link( $path ) || hash_file( 'sha256', $path ) !== $finding['hash'] ) {
				return new \WP_Error( 'pressbastion_scan_changed', __( 'The file has changed since the scan. Run the scan again before deleting it.', 'pressbastion' ) );
			}
			wp_delete_file( $path );
			if ( is_file( $path ) ) {
				return new \WP_Error( 'pressbastion_scan_stuck', __( 'The file could not be deleted. Check its permissions, or delete it over SFTP.', 'pressbastion' ) );
			}
			/* translators: %s: file name */
			$this->log->add( 'scan_deleted', 'warning', sprintf( __( 'File deleted from the malware scan results: %s', 'pressbastion' ), $finding['file'] ), get_current_user_id() );
		}
		$state = $this->state();
		array_splice( $state['findings'], $index, 1 );
		update_option( self::OPTION, $state, false );
		return true;
	}

	/** Number of results that have not been ignored. */
	public function open_count() {
		$state = $this->state();
		if ( 'done' !== $state['status'] ) {
			return 0;
		}
		$ignored = $this->ignored();
		$open    = 0;
		foreach ( $state['findings'] as $finding ) {
			if ( ! isset( $ignored[ $finding['id'] ] ) || $ignored[ $finding['id'] ] !== $finding['hash'] ) {
				++$open;
			}
		}
		return $open;
	}

	public function status() {
		$state    = $this->state();
		$ignored  = $this->ignored();
		$findings = array();
		foreach ( $state['findings'] as $finding ) {
			$findings[] = array(
				'id'         => $finding['id'],
				'file'       => $finding['file'],
				'kind'       => $finding['kind'],
				'title'      => $finding['title'],
				'severity'   => $finding['severity'],
				'line'       => $finding['line'],
				'size'       => $finding['size'],
				'modified'   => $finding['modified'] ? gmdate( 'Y-m-d\TH:i:s\Z', $finding['modified'] ) : '',
				'ignored'    => isset( $ignored[ $finding['id'] ] ) && $ignored[ $finding['id'] ] === $finding['hash'],
				'can_delete' => self::can_delete( $finding ),
			);
		}
		$running = $this->running();
		$next    = wp_next_scheduled( self::CRON_HOOK );
		return array(
			'status'      => $running ? 'running' : ( 'done' === $state['status'] ? 'done' : 'idle' ),
			'phase'       => $running ? $state['phase'] : '',
			'progress'    => $running && $state['total'] > 0 ? min( 99, (int) floor( 100 * $state['checked'] / $state['total'] ) ) : 0,
			'checked'     => (int) $state['checked'],
			'trigger'     => (string) $state['trigger'],
			'finished_at' => 'done' === $state['status'] && $state['finished'] ? gmdate( 'Y-m-d\TH:i:s\Z', (int) $state['finished'] ) : '',
			'core'        => (string) $state['core'],
			'notes'       => array_values( (array) $state['notes'] ),
			'findings'    => $running ? array() : $findings,
			'schedule'    => $this->schedule_setting(),
			'next_at'     => $next ? gmdate( 'Y-m-d\TH:i:s\Z', (int) $next ) : '',
			'signatures'  => count( $this->signatures() ),
		);
	}
}
