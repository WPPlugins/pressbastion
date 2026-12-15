import { useState } from '@wordpress/element';
import { Button, ExternalLink, Notice } from '@wordpress/components';
import { __, _n, sprintf } from '@wordpress/i18n';

import { post, errorText, useResource } from './api';
import { Badge, Failure, Loading, formatTime } from './ui';

const severityLabel = {
	critical: __( 'Critical', 'pressbastion' ),
	high: __( 'High', 'pressbastion' ),
	medium: __( 'Medium', 'pressbastion' ),
	low: __( 'Low', 'pressbastion' ),
	unknown: __( 'Unrated', 'pressbastion' ),
};

const kindLabel = {
	plugin: __( 'Plugin', 'pressbastion' ),
	theme: __( 'Theme', 'pressbastion' ),
	core: __( 'WordPress', 'pressbastion' ),
};

/* Installed plugins, themes and WordPress versions with known security holes. */
export default function Vulnerabilities( { notify } ) {
	const { data, error, loading, setData } = useResource( '/vulns' );
	const [ busy, setBusy ] = useState( false );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const send = ( body, message ) => {
		setBusy( true );
		post( '/vulns', body )
			.then( ( fresh ) => {
				setData( fresh );
				notify( fresh.last_error ? fresh.last_error : message );
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( false ) );
	};

	if ( ! data.wanted ) {
		return (
			<div className="pb-licence">
				<p>
					<Badge>{ __( 'Off', 'pressbastion' ) }</Badge>{ ' ' }
					{ __( 'PressBastion can tell you when a plugin, theme or WordPress version on this site has a known security hole, and which version fixes it.', 'pressbastion' ) }
				</p>
				<p className="pb-muted">
					{ sprintf(
						/* translators: %s: host name */
						__( 'To do that, once a day it sends %s the names and versions of your installed plugins and themes, your WordPress version and this site’s address. Nothing else, and the list is not stored. Off until you switch it on.', 'pressbastion' ),
						data.store
					) }
				</p>
				<div className="pb-btnrow">
					<Button variant="primary" isBusy={ busy } disabled={ busy } onClick={ () => send( { enabled: true }, __( 'Vulnerability checks are on.', 'pressbastion' ) ) }>
						{ __( 'Turn vulnerability checks on', 'pressbastion' ) }
					</Button>
				</div>
			</div>
		);
	}

	return (
		<div className="pb-licence">
			<p>
				{ data.items.length === 0 && data.checked_at && <Badge tone="accent">{ __( 'None found', 'pressbastion' ) }</Badge> }
				{ data.items.length > 0 && <Badge tone="warn">{ __( 'Update needed', 'pressbastion' ) }</Badge> }
				{ ! data.checked_at && <Badge>{ __( 'Not checked yet', 'pressbastion' ) }</Badge> }{ ' ' }
				{ data.checked_at &&
					data.items.length === 0 &&
					sprintf(
						/* translators: %d: number of items checked */
						__( 'Nothing you have installed has a known vulnerability (%d items checked).', 'pressbastion' ),
						data.count
					) }
				{ data.items.length > 0 &&
					sprintf(
						/* translators: %d: number of plugins or themes */
						_n( '%d installed item has a known vulnerability.', '%d installed items have known vulnerabilities.', data.items.length, 'pressbastion' ),
						data.items.length
					) }
			</p>
			{ data.last_error && (
				<Notice status="warning" isDismissible={ false }>
					{ data.last_error }
				</Notice>
			) }
			{ data.items.length > 0 && (
				<ul className="pb-findings">
					{ data.items.map( ( item ) => {
						const fixes = item.vulns.map( ( v ) => v.fixed_in ).filter( Boolean );
						const unfixed = item.vulns.some( ( v ) => v.unfixed || ( ! v.fixed_in && item.kind !== 'core' ) );
						return (
							<li key={ item.kind + item.slug }>
								<div>
									<p className="pb-strong">
										{ item.name } { item.version } <span className="pb-muted">· { kindLabel[ item.kind ] }</span>
									</p>
									{ item.vulns.map( ( v ) => (
										<p key={ v.id }>
											<Badge tone={ v.severity === 'critical' || v.severity === 'high' ? 'warn' : 'neutral' }>{ severityLabel[ v.severity ] }</Badge> { v.title }{ ' ' }
											{ v.link && <ExternalLink href={ v.link }>{ v.cve || __( 'Details', 'pressbastion' ) }</ExternalLink> }
										</p>
									) ) }
									{ item.total > item.vulns.length && (
										<p className="pb-muted">
											{ sprintf(
												/* translators: %d: number */
												__( 'And %d more.', 'pressbastion' ),
												item.total - item.vulns.length
											) }
										</p>
									) }
									<p className="pb-muted">
										{ item.kind === 'core' && __( 'Update WordPress to the latest version.', 'pressbastion' ) }
										{ item.kind !== 'core' &&
											fixes.length > 0 &&
											! unfixed &&
											sprintf(
												/* translators: %s: version number */
												__( 'Fixed in %s. Update it.', 'pressbastion' ),
												fixes.sort( ( a, b ) => b.localeCompare( a, undefined, { numeric: true } ) )[ 0 ]
											) }
										{ item.kind !== 'core' && unfixed && __( 'At least one of these has no known fix yet. Check for an update; if there is none, consider removing it.', 'pressbastion' ) }
									</p>
								</div>
								<div className="pb-findings__actions">
									<Button variant="secondary" href={ data.updates }>
										{ __( 'Updates', 'pressbastion' ) }
									</Button>
								</div>
							</li>
						);
					} ) }
				</ul>
			) }
			<div className="pb-btnrow">
				<Button variant="secondary" isBusy={ busy } disabled={ busy } onClick={ () => send( { refresh: true }, __( 'Checked.', 'pressbastion' ) ) }>
					{ __( 'Check now', 'pressbastion' ) }
				</Button>
				{ data.opted_in && (
					<Button variant="tertiary" disabled={ busy } onClick={ () => send( { enabled: false }, __( 'Vulnerability checks are off.', 'pressbastion' ) ) }>
						{ __( 'Turn off', 'pressbastion' ) }
					</Button>
				) }
				<span className="pb-muted">
					{ data.checked_at &&
						sprintf(
							/* translators: %s: date and time */
							__( 'Last checked %s. Checked every day and after updates.', 'pressbastion' ),
							formatTime( data.checked_at )
						) }{ ' ' }
					{ __( 'Vulnerability data: WPVulnerability.com.', 'pressbastion' ) }
				</span>
			</div>
		</div>
	);
}
