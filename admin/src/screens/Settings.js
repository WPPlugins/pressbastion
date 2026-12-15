import { useEffect, useState } from '@wordpress/element';
import { Button, CheckboxControl, Notice, SelectControl, TextControl, TextareaControl, ToggleControl } from '@wordpress/components';
import { __, sprintf } from '@wordpress/i18n';

import { post, errorText, useResource } from '../api';
import { Card, Failure, Loading, PageHead } from '../ui';
import PluginFiles from '../PluginFiles';

const sources = [
	{ value: 'remote_addr', label: __( 'The connection itself (no proxy)', 'pressbastion' ) },
	{ value: 'cf_connecting', label: __( 'CF-Connecting-IP header (Cloudflare)', 'pressbastion' ) },
	{ value: 'x_forwarded_for', label: __( 'X-Forwarded-For header', 'pressbastion' ) },
	{ value: 'x_real_ip', label: __( 'X-Real-IP header', 'pressbastion' ) },
];

const headerNames = {
	cf_connecting: 'CF-Connecting-IP',
	x_forwarded_for: 'X-Forwarded-For',
	x_real_ip: 'X-Real-IP',
};

const alertKinds = [
	{ id: 'lockout', label: __( 'An address is locked out after failed sign-ins', 'pressbastion' ) },
	{ id: 'admin', label: __( 'An administrator account is created, or a user is made an administrator', 'pressbastion' ) },
	{ id: 'protection_off', label: __( 'A protection is switched off, or an administrator loses two-factor login', 'pressbastion' ) },
	{ id: 'twofactor', label: __( 'Someone with the right password keeps entering wrong two-factor codes', 'pressbastion' ) },
	{ id: 'vuln', label: __( 'A plugin, theme or WordPress version on this site has a known vulnerability', 'pressbastion' ) },
	{ id: 'scan', label: __( 'The malware scan finds a file that needs a look', 'pressbastion' ) },
	{ id: 'firewall', label: __( 'The firewall blocks an attack (one email an hour at most)', 'pressbastion' ) },
];

export default function Settings( { notify } ) {
	const { data, error, loading, setData } = useResource( '/settings' );
	const [ network, setNetwork ] = useState( null );
	const [ alerts, setAlerts ] = useState( null );
	const [ busy, setBusy ] = useState( '' );

	useEffect( () => {
		if ( data ) {
			setNetwork( {
				ip_source: data.network.ip_source,
				proxies: data.network.trusted_proxies.join( '\n' ),
			} );
			setAlerts( { enabled: data.alerts.enabled, email: data.alerts.email, events: data.alerts.events } );
		}
	}, [ data ] );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}
	if ( ! network || ! alerts ) {
		return <Loading />;
	}

	const save = ( section, payload, message ) => {
		setBusy( section );
		post( '/settings', payload )
			.then( ( saved ) => {
				setData( saved );
				notify( message );
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( '' ) );
	};

	const proxies = network.proxies
		.split( /[\s,]+/ )
		.map( ( p ) => p.trim() )
		.filter( Boolean );
	const usingHeader = network.ip_source !== 'remote_addr';
	const seen = Object.keys( data.network.headers_seen )
		.filter( ( k ) => data.network.headers_seen[ k ] )
		.map( ( k ) => headerNames[ k ] );

	return (
		<>
			<PageHead
				title={ __( 'Settings', 'pressbastion' ) }
				intro={ __( 'How PressBastion works out who is visiting, and when it emails you.', 'pressbastion' ) }
			/>

			<Card title={ __( 'Visitor addresses', 'pressbastion' ) }>
				<p>
					{ sprintf(
						/* translators: %s: IP address */
						__( 'PressBastion sees your address as %s.', 'pressbastion' ),
						data.network.current || '—'
					) }{ ' ' }
					{ data.network.current !== data.network.remote &&
						sprintf(
							/* translators: %s: IP address */
							__( 'The connection came from %s.', 'pressbastion' ),
							data.network.remote
						) }
				</p>
				<p className="pb-muted pb-gap">
					{ __( 'Compare that with your real public address. If it is different, or it is the same for every visitor, your site is behind a proxy or CDN. Lockouts and blocks would then hit everyone at once, so tell PressBastion which header carries the real address and which proxies may be believed.', 'pressbastion' ) }
				</p>
				{ seen.length > 0 && (
					<p className="pb-muted pb-gap">
						{ sprintf(
							/* translators: %s: list of header names */
							__( 'This request arrived with: %s.', 'pressbastion' ),
							seen.join( ', ' )
						) }
					</p>
				) }
				<div className="pb-stack">
					<SelectControl
						__nextHasNoMarginBottom
						__next40pxDefaultSize
						label={ __( 'Take the visitor address from', 'pressbastion' ) }
						value={ network.ip_source }
						options={ sources }
						onChange={ ( ip_source ) => setNetwork( { ...network, ip_source } ) }
					/>
					{ usingHeader && (
						<TextareaControl
							__nextHasNoMarginBottom
							label={ __( 'Trusted proxy addresses', 'pressbastion' ) }
							help={ __( 'One address or range per line. The header is only believed when the connection comes from one of these.', 'pressbastion' ) }
							rows={ 4 }
							value={ network.proxies }
							onChange={ ( value ) => setNetwork( { ...network, proxies: value } ) }
						/>
					) }
					{ usingHeader && proxies.length === 0 && (
						<Notice status="warning" isDismissible={ false }>
							{ __( 'With no trusted proxies listed, the header is ignored and the connection address is used.', 'pressbastion' ) }
						</Notice>
					) }
				</div>
				<div className="pb-actions">
					<Button
						variant="primary"
						isBusy={ busy === 'network' }
						disabled={ !! busy }
						onClick={ () =>
							save(
								'network',
								{ network: { ip_source: network.ip_source, trusted_proxies: usingHeader ? proxies : [] } },
								__( 'Address settings saved.', 'pressbastion' )
							)
						}
					>
						{ __( 'Save address settings', 'pressbastion' ) }
					</Button>
				</div>
			</Card>

			<Card title={ __( 'Email alerts', 'pressbastion' ) }>
				<div className="pb-stack">
					<ToggleControl
						__nextHasNoMarginBottom
						label={ __( 'Send email alerts', 'pressbastion' ) }
						checked={ alerts.enabled }
						onChange={ ( enabled ) => setAlerts( { ...alerts, enabled } ) }
					/>
					<TextControl
						__nextHasNoMarginBottom
						__next40pxDefaultSize
						type="email"
						label={ __( 'Send alerts to', 'pressbastion' ) }
						help={ sprintf(
							/* translators: %s: email address */
							__( 'Leave empty to use the site admin address. Alerts currently go to %s.', 'pressbastion' ),
							data.alerts.recipient
						) }
						value={ alerts.email }
						disabled={ ! alerts.enabled }
						onChange={ ( email ) => setAlerts( { ...alerts, email } ) }
					/>
					<fieldset className="pb-checks" disabled={ ! alerts.enabled }>
						<legend>{ __( 'Email me when', 'pressbastion' ) }</legend>
						{ alertKinds.map( ( kind ) => (
							<CheckboxControl
								key={ kind.id }
								__nextHasNoMarginBottom
								label={ kind.label }
								checked={ !! alerts.events[ kind.id ] }
								onChange={ ( checked ) => setAlerts( { ...alerts, events: { ...alerts.events, [ kind.id ]: checked } } ) }
							/>
						) ) }
					</fieldset>
				</div>
				<div className="pb-actions">
					<Button
						variant="primary"
						isBusy={ busy === 'alerts' }
						disabled={ !! busy }
						onClick={ () => save( 'alerts', { alerts }, __( 'Alert settings saved.', 'pressbastion' ) ) }
					>
						{ __( 'Save alert settings', 'pressbastion' ) }
					</Button>
				</div>
			</Card>

			<Card title={ __( 'Plugin files', 'pressbastion' ) }>
				<PluginFiles notify={ notify } />
			</Card>
		</>
	);
}
