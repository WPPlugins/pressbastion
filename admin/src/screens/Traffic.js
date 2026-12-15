import { useEffect, useRef, useState } from '@wordpress/element';
import { Button, Notice, SelectControl, TextControl, ToggleControl } from '@wordpress/components';
import { __, sprintf } from '@wordpress/i18n';

import { get, post, errorText, useResource } from '../api';
import { Badge, Card, Failure, Loading, PageHead, formatTime } from '../ui';

const flagLabel = {
	notfound: __( 'Not found', 'pressbastion' ),
	blocked: __( 'Blocked', 'pressbastion' ),
	limited: __( 'Rate limited', 'pressbastion' ),
};

/* The live list of requests. Asks for new rows every five seconds while open. */
function Live( { onBlock, myIp } ) {
	const [ rows, setRows ] = useState( [] );
	const [ filter, setFilter ] = useState( '' );
	const [ paused, setPaused ] = useState( false );
	const newest = useRef( 0 );

	useEffect( () => {
		let alive = true;
		newest.current = 0;
		setRows( [] );
		const load = () =>
			get( '/traffic/log&after=' + newest.current + ( filter ? '&filter=' + filter : '' ) )
				.then( ( fresh ) => {
					if ( ! alive || fresh.items.length === 0 ) {
						return;
					}
					newest.current = fresh.items[ 0 ].id;
					setRows( ( old ) => fresh.items.concat( old ).slice( 0, 200 ) );
				} )
				.catch( () => {} );
		load();
		const timer = paused ? null : setInterval( load, 5000 );
		return () => {
			alive = false;
			if ( timer ) {
				clearInterval( timer );
			}
		};
	}, [ filter, paused ] );

	return (
		<>
			<div className="pb-btnrow">
				<SelectControl
					__nextHasNoMarginBottom
					__next40pxDefaultSize
					hideLabelFromVision
					label={ __( 'Show', 'pressbastion' ) }
					value={ filter }
					options={ [
						{ value: '', label: __( 'All requests', 'pressbastion' ) },
						{ value: 'notfound', label: __( 'Not found (404)', 'pressbastion' ) },
						{ value: 'blocked', label: __( 'Blocked', 'pressbastion' ) },
						{ value: 'limited', label: __( 'Rate limited', 'pressbastion' ) },
					] }
					onChange={ setFilter }
				/>
				<Button variant="tertiary" onClick={ () => setPaused( ! paused ) }>
					{ paused ? __( 'Resume', 'pressbastion' ) : __( 'Pause', 'pressbastion' ) }
				</Button>
				<span className="pb-muted" aria-live="polite">
					{ paused ? __( 'Paused.', 'pressbastion' ) : __( 'Updates every 5 seconds.', 'pressbastion' ) }
				</span>
			</div>
			{ rows.length === 0 ? (
				<p className="pb-muted">{ __( 'No requests recorded yet. Your own admin screens are not recorded.', 'pressbastion' ) }</p>
			) : (
				<div className="pb-tablewrap">
					<table className="pb-table">
						<thead>
							<tr>
								<th scope="col">{ __( 'Time', 'pressbastion' ) }</th>
								<th scope="col">{ __( 'Address', 'pressbastion' ) }</th>
								<th scope="col">{ __( 'Request', 'pressbastion' ) }</th>
								<th scope="col">{ __( 'Result', 'pressbastion' ) }</th>
								<th scope="col">{ __( 'Browser or bot', 'pressbastion' ) }</th>
								<th scope="col">
									<span className="screen-reader-text">{ __( 'Actions', 'pressbastion' ) }</span>
								</th>
							</tr>
						</thead>
						<tbody>
							{ rows.map( ( row ) => (
								<tr key={ row.id }>
									<td className="pb-nowrap">{ formatTime( row.time ) }</td>
									<td>
										{ row.ip }
										{ row.user && <span className="pb-muted"> · { row.user }</span> }
									</td>
									<td className="pb-break">
										{ row.method } { row.path }
									</td>
									<td className="pb-nowrap">
										{ row.flag ? <Badge tone={ row.flag === 'notfound' ? 'neutral' : 'warn' }>{ flagLabel[ row.flag ] }</Badge> : row.status }
									</td>
									<td className="pb-break pb-muted">{ row.agent }</td>
									<td>
										{ row.ip && row.ip !== myIp && (
											<Button variant="link" isDestructive onClick={ () => onBlock( row.ip ) }>
												{ __( 'Block', 'pressbastion' ) }
											</Button>
										) }
									</td>
								</tr>
							) ) }
						</tbody>
					</table>
				</div>
			) }
		</>
	);
}

export default function Traffic( { notify } ) {
	const { data, error, loading, setData } = useResource( '/traffic' );
	const [ busy, setBusy ] = useState( false );
	const [ form, setForm ] = useState( null );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const values = form || { limit: String( data.limit ), miss_limit: String( data.miss_limit ), block_minutes: String( data.block_minutes ), action: data.action };

	const send = ( body, message ) => {
		setBusy( true );
		return post( '/traffic', body )
			.then( ( fresh ) => {
				setData( fresh );
				setForm( null );
				notify( message );
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( false ) );
	};

	const block = ( ip ) =>
		post( '/firewall/ips', { list: 'block', value: ip, note: __( 'Blocked from the traffic screen', 'pressbastion' ) } )
			.then( () => notify( sprintf( /* translators: %s: IP address */ __( '%s is now blocked by the firewall.', 'pressbastion' ), ip ) ) )
			.catch( ( e ) => notify( errorText( e ) ) );

	const number = ( key, min, max ) => {
		const n = parseInt( values[ key ], 10 );
		return Number.isInteger( n ) && n >= min && n <= max ? n : null;
	};
	const save = () => {
		const body = { limit: number( 'limit', 30, 5000 ), miss_limit: number( 'miss_limit', 5, 1000 ), block_minutes: number( 'block_minutes', 1, 1440 ), action: values.action };
		if ( body.limit === null || body.miss_limit === null || body.block_minutes === null ) {
			notify( __( 'Check the numbers: requests 30 to 5000, missing pages 5 to 1000, minutes 1 to 1440.', 'pressbastion' ) );
			return;
		}
		send( body, __( 'Saved.', 'pressbastion' ) );
	};

	return (
		<>
			<PageHead
				title={ __( 'Traffic', 'pressbastion' ) }
				intro={ __( 'Slow down or block addresses that hammer the site, and see who is visiting right now. Signed-in editors, allow-listed addresses and genuine search engines are never limited.', 'pressbastion' ) }
			/>

			{ data.overridden && (
				<Notice status="warning" isDismissible={ false }>
					{ __( 'Rate limiting is switched off by PRESSBASTION_DISABLE_RATE_LIMIT in wp-config.php.', 'pressbastion' ) }
				</Notice>
			) }

			<Card title={ __( 'Rate limiting', 'pressbastion' ) }>
				<div className="pb-licence">
					<ToggleControl
						__nextHasNoMarginBottom
						label={ __( 'Limit how fast one address can make requests', 'pressbastion' ) }
						help={ __( 'Counts page requests per address each minute. Images, styles and scripts served directly by the web server are not counted.', 'pressbastion' ) }
						checked={ data.enabled }
						disabled={ busy }
						onChange={ ( on ) => send( { enabled: on }, on ? __( 'Rate limiting is on.', 'pressbastion' ) : __( 'Rate limiting is off.', 'pressbastion' ) ) }
					/>
					<div className="pb-fields">
						<TextControl __nextHasNoMarginBottom __next40pxDefaultSize type="number" min="30" max="5000" label={ __( 'Requests a minute', 'pressbastion' ) } help={ __( 'A person browsing makes a few dozen at most.', 'pressbastion' ) } value={ values.limit } onChange={ ( v ) => setForm( { ...values, limit: v } ) } />
						<TextControl __nextHasNoMarginBottom __next40pxDefaultSize type="number" min="5" max="1000" label={ __( 'Missing pages a minute', 'pressbastion' ) } help={ __( 'Scanners guessing at file names produce many.', 'pressbastion' ) } value={ values.miss_limit } onChange={ ( v ) => setForm( { ...values, miss_limit: v } ) } />
						<SelectControl
							__nextHasNoMarginBottom
							__next40pxDefaultSize
							label={ __( 'When an address goes over', 'pressbastion' ) }
							value={ values.action }
							options={ [
								{ value: 'throttle', label: __( 'Refuse it until the minute is up', 'pressbastion' ) },
								{ value: 'block', label: __( 'Block it for a while', 'pressbastion' ) },
							] }
							onChange={ ( v ) => setForm( { ...values, action: v } ) }
						/>
						{ values.action === 'block' && <TextControl __nextHasNoMarginBottom __next40pxDefaultSize type="number" min="1" max="1440" label={ __( 'Block for (minutes)', 'pressbastion' ) } value={ values.block_minutes } onChange={ ( v ) => setForm( { ...values, block_minutes: v } ) } /> }
					</div>
					<div className="pb-btnrow">
						<Button variant="primary" isBusy={ busy } disabled={ busy || ! form } onClick={ save }>
							{ __( 'Save limits', 'pressbastion' ) }
						</Button>
					</div>
				</div>
			</Card>

			{ data.blocks.length > 0 && (
				<Card title={ __( 'Blocked by the rate limit', 'pressbastion' ) }>
					<ul className="pb-findings">
						{ data.blocks.map( ( b ) => (
							<li key={ b.ip }>
								<div>
									<p className="pb-strong">{ b.ip }</p>
									<p className="pb-muted">{ sprintf( /* translators: %s: date and time */ __( 'Until %s', 'pressbastion' ), formatTime( b.until ) ) }</p>
								</div>
								<div className="pb-findings__actions">
									<Button variant="secondary" disabled={ busy } onClick={ () => send( { unblock: b.ip }, __( 'Unblocked.', 'pressbastion' ) ) }>
										{ __( 'Unblock', 'pressbastion' ) }
									</Button>
								</div>
							</li>
						) ) }
					</ul>
				</Card>
			) }

			{ ( data.enabled || data.live ) && (
				<Card title={ __( 'Busiest addresses, last 10 minutes', 'pressbastion' ) }>
					{ data.top.length === 0 ? (
						<p className="pb-muted">{ __( 'Nothing counted yet.', 'pressbastion' ) }</p>
					) : (
						<div className="pb-tablewrap">
							<table className="pb-table">
								<thead>
									<tr>
										<th scope="col">{ __( 'Address', 'pressbastion' ) }</th>
										<th scope="col">{ __( 'Requests', 'pressbastion' ) }</th>
										<th scope="col">{ __( 'Missing pages', 'pressbastion' ) }</th>
										<th scope="col">
											<span className="screen-reader-text">{ __( 'Actions', 'pressbastion' ) }</span>
										</th>
									</tr>
								</thead>
								<tbody>
									{ data.top.map( ( row ) => (
										<tr key={ row.ip }>
											<td>
												{ row.ip } { row.ip === data.my_ip && <Badge>{ __( 'You', 'pressbastion' ) }</Badge> }
											</td>
											<td>{ row.hits }</td>
											<td>{ row.misses }</td>
											<td>
												{ row.ip !== data.my_ip && (
													<Button variant="link" isDestructive onClick={ () => block( row.ip ) }>
														{ __( 'Block', 'pressbastion' ) }
													</Button>
												) }
											</td>
										</tr>
									) ) }
								</tbody>
							</table>
						</div>
					) }
				</Card>
			) }

			<Card title={ __( 'Live traffic', 'pressbastion' ) }>
				<div className="pb-licence pb-licence--wide">
					<ToggleControl
						__nextHasNoMarginBottom
						label={ __( 'Record recent requests', 'pressbastion' ) }
						help={ __( 'Keeps the address, page, result and browser of each request for one day (5,000 requests at most), in this site’s own database. It adds one small database write to every page request, so leave it off on a very busy site unless you are investigating something. Switching it off deletes the record.', 'pressbastion' ) }
						checked={ data.live }
						disabled={ busy }
						onChange={ ( on ) => send( { live: on }, on ? __( 'Live traffic is on.', 'pressbastion' ) : __( 'Live traffic is off and the record is deleted.', 'pressbastion' ) ) }
					/>
					{ data.live && <Live onBlock={ block } myIp={ data.my_ip } /> }
				</div>
			</Card>
		</>
	);
}
