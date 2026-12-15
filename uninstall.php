<?php
/**
 * Runs when the plugin is deleted from the Plugins screen. Removes everything
 * PressBastion stored.
 *
 * @package PressBastion
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

global $wpdb;

delete_option( 'pressbastion_settings' );
delete_option( 'pressbastion_licence' );
delete_option( 'pressbastion_feed' );
delete_option( 'pressbastion_sharing' );
delete_option( 'pressbastion_scan' );
delete_option( 'pressbastion_vulns' );
delete_option( 'pressbastion_update' );
wp_clear_scheduled_hook( 'pressbastion_vulns_refresh' );
delete_option( 'pressbastion_scan_queue' );
delete_option( 'pressbastion_scan_ignored' );
wp_clear_scheduled_hook( 'pressbastion_scan' );
wp_clear_scheduled_hook( 'pressbastion_scan_continue' );
wp_clear_scheduled_hook( 'pressbastion_sync' );
delete_option( 'pressbastion_integrity' );
delete_option( 'pressbastion_db_version' );
wp_clear_scheduled_hook( 'pressbastion_daily' );

// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}pressbastion_log" );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}pressbastion_firewall" );
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}pressbastion_rate" ); // phpcs:ignore WordPress.DB
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}pressbastion_traffic" ); // phpcs:ignore WordPress.DB
delete_option( 'pressbastion_rate_blocks' );

// Two-factor secrets and recovery codes, for every user.
foreach ( array( '_pressbastion_2fa', '_pressbastion_2fa_pending', '_pressbastion_2fa_recovery' ) as $pressbastion_meta_key ) {
	delete_metadata( 'user', 0, $pressbastion_meta_key, '', true );
}

// Lockout and failure counters.
// phpcs:ignore WordPress.DB.DirectDatabaseQuery
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\_transient\_pb\_%' OR option_name LIKE '\_transient\_timeout\_pb\_%'" );
