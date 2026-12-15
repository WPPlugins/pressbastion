import { useState } from '@wordpress/element';
import { Button, Notice, TextControl, ToggleControl } from '@wordpress/components';
import { __, sprintf } from '@wordpress/i18n';

import { del, get, post, errorText, useResource } from '../api';
import { Badge, Card, Failure, Loading, PageHead, ProHint, formatTime } from '../ui';

const modes = [
	{
		id: 'off',
		label: __( 'Off', 'pressbastion' ),
		text: __( 'Requests are not inspected. Your block list still applies.', 'pressbastion' ),
	},
	{
		id: 'learning',
		label: __( 'Learning', 'pressbastion' ),
		text: __( 'Attacks are recorded but let through. Run this for a week to check nothing ordinary is flagged.', 'pressbastion' ),
	},
	{
		id: 'blocking',
		label: __( 'Blocking', 'pressbastion' ),
		text: __( 'Attacks are refused and recorded.', 'pressbastion' ),
	},
];

const categories = {
	sql: __( 'SQL injection', 'pressbastion' ),
	xss: __( 'Cross-site scripting', 'pressbastion' ),
	files: __( 'File access', 'pressbastion' ),
	code: __( 'Code injection', 'pressbastion' ),
	bots: __( 'Bots and scanners', 'pressbastion' ),
};

const views = [
	{ id: 'rules', label: __( 'Rules', 'pressbastion' ) },
	{ id: 'log', label: __( 'Flagged requests', 'pressbastion' ) },
	{ id: 'ips', label: __( 'Address lists', 'pressbastion' ) },
];

const PER_PAGE = 20;

function Rules( { data, setData, notify } ) {
	const toggle = ( rule, enabled ) => {
		const previous = data;
		setData( { ...data, rules: data.rules.map( ( r ) => ( r.id === rule.id ? { ...r, enabled } : r ) ) } );
		post( '/firewall', { rule: rule.id, enabled } )
			.then( setData )
			.catch( ( e ) => {
				setData( previous );
				notify( errorText( e ) );
			} );
	};

	return Object.keys( categories )
		.filter( ( cat ) => data.rules.some( ( r ) => r.category === cat ) )
		.map( ( cat ) => (
			<Card key={ cat } className="pb-card--flush">
				<p className="pb-cat">{ categories[ cat ] }</p>
				<ul className="pb-rows">
					{ data.rules
						.filter( ( r ) => r.category === cat )
						.map( ( rule ) => (
							<li key={ rule.id } className="pb-row">
								<div className="pb-row__text">
									<p className="pb-row__title">{ rule.title }</p>
									<p className="pb-muted">{ rule.description }</p>
								</div>
								<ToggleControl
									__nextHasNoMarginBottom
									label={ <span className="screen-reader-text">{ rule.title }</span> }
									checked={ rule.enabled }
									onChange={ ( value ) => toggle( rule, value ) }
								/>
							</li>
						) ) }
				</ul>
			</Card>
		) );
}

function Log( { myIp, onBlock } ) {
	const [ page, setPage ] = useState( 1 );
	const { data, error, loading } = useResource( `/firewall/log?page=${ page }&per_page=${ PER_PAGE }` );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const pages = Math.max( 1, Math.ceil( data.total / PER_PAGE ) );

	return (
		<Card className="pb-card--flush">
			{ data.items.length === 0 ? (
				<p className="pb-muted pb-pad">{ __( 'No request has matched a rule yet.', 'pressbastion' ) }</p>
			) : (
				<div className="pb-tablewrap">
					<table className="pb-table">
						<thead>
							<tr>
								<th scope="col">{ __( 'When', 'pressbastion' ) }</th>
								<th scope="col">{ __( 'Result', 'pressbastion' ) }</th>
								<th scope="col">{ __( 'Rule and request', 'pressbastion' ) }</th>
								<th scope="col">{ __( 'Address', 'pressbastion' ) }</th>
							</tr>
						</thead>
						<tbody>
							{ data.items.map( ( row ) => (
								<tr key={ row.id }>
									<td className="pb-nowrap">
										<time dateTime={ row.time }>{ formatTime( row.time ) }</time>
										<div className="pb-muted pb-mono">{ row.ref }</div>
									</td>
									<td>
										<Badge tone={ row.action === 'blocked' ? 'warn' : 'note' }>
											{ row.action === 'blocked' ? __( 'Blocked', 'pressbastion' ) : __( 'Recorded', 'pressbastion' ) }
										</Badge>
									</td>
									<td>
										<div className="pb-strong">{ row.title }</div>
										<div className="pb-mono pb-break">
											{ row.method } { row.uri }
										</div>
										{ row.excerpt && (
											<div className="pb-muted pb-mono pb-break">
												{ __( 'Matched:', 'pressbastion' ) } { row.excerpt }
											</div>
										) }
									</td>
									<td className="pb-nowrap">
										<div className="pb-mono">{ row.ip || '—' }</div>
										{ row.ip && row.ip !== myIp && row.rule !== 'blocklist' && (
											<Button variant="link" onClick={ () => onBlock( row.ip ) }>
												{ __( 'Block address', 'pressbastion' ) }
											</Button>
										) }
									</td>
								</tr>
							) ) }
						</tbody>
					</table>
				</div>
			) }
			{ pages > 1 && (
				<div className="pb-pager">
					<Button variant="secondary" disabled={ page <= 1 || loading } onClick={ () => setPage( page - 1 ) }>
						{ __( 'Newer', 'pressbastion' ) }
					</Button>
					<span className="pb-muted">
						{ sprintf(
							/* translators: 1: current page, 2: total pages */
							__( 'Page %1$d of %2$d', 'pressbastion' ),
							page,
							pages
						) }
					</span>
					<Button variant="secondary" disabled={ page >= pages || loading } onClick={ () => setPage( page + 1 ) }>
						{ __( 'Older', 'pressbastion' ) }
					</Button>
				</div>
			) }
		</Card>
	);
}

function AddressList( { title, intro, list, entries, onAdd, onRemove } ) {
	const [ value, setValue ] = useState( '' );
	const [ note, setNote ] = useState( '' );
	const [ busy, setBusy ] = useState( false );

	const submit = ( event ) => {
		event.preventDefault();
		setBusy( true );
		onAdd( list, value, note )
			.then( ( ok ) => {
				if ( ok ) {
					setValue( '' );
					setNote( '' );
				}
			} )
			.finally( () => setBusy( false ) );
	};

	return (
		<Card title={ title }>
			<p className="pb-muted">{ intro }</p>
			<form className="pb-inline" onSubmit={ submit }>
				<TextControl
					__nextHasNoMarginBottom
					__next40pxDefaultSize
					label={ __( 'Address or range', 'pressbastion' ) }
					placeholder="203.0.113.7"
					value={ value }
					onChange={ setValue }
				/>
				<TextControl
					__nextHasNoMarginBottom
					__next40pxDefaultSize
					label={ __( 'Note (optional)', 'pressbastion' ) }
					value={ note }
					onChange={ setNote }
				/>
				<Button variant="primary" type="submit" __next40pxDefaultSize isBusy={ busy } disabled={ busy || ! value.trim() }>
					{ __( 'Add', 'pressbastion' ) }
				</Button>
			</form>
			{ entries.length > 0 && (
				<ul className="pb-entries">
					{ entries.map( ( entry ) => (
						<li key={ entry.value } className="pb-entry">
							<span className="pb-mono pb-strong">{ entry.value }</span>
							<span className="pb-muted pb-entry__note">{ entry.note }</span>
							<Button variant="link" isDestructive onClick={ () => onRemove( list, entry.value ) }>
								{ __( 'Remove', 'pressbastion' ) }
							</Button>
						</li>
					) ) }
				</ul>
			) }
		</Card>
	);
}

/*
 * Extra rules downloaded from PressBastion. Off unless the site has a Pro
 * licence or the owner switches it on here.
 */
function RuleUpdates( { notify, onRules } ) {
	const { data, error, loading, setData } = useResource( '/feed' );
	const [ busy, setBusy ] = useState( false );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const send = ( body, message ) => {
		setBusy( true );
		post( '/feed', body )
			.then( ( fresh ) => {
				setData( fresh );
				notify( fresh.last_error ? fresh.last_error : message );
				onRules();
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( false ) );
	};

	const live = data.tier === 'pro';
	let line = __( 'This site uses only the rules built into the plugin.', 'pressbastion' );
	if ( data.wanted && live ) {
		line = __( 'New rules arrive as PressBastion publishes them.', 'pressbastion' );
	} else if ( data.wanted ) {
		line = sprintf(
			/* translators: %d: number of days */
			__( 'New rules arrive %d days after PressBastion publishes them. A Pro licence delivers them at once.', 'pressbastion' ),
			data.delay
		);
	}

	return (
		<div className="pb-licence">
			<p>
				<Badge tone={ data.wanted ? 'accent' : 'neutral' }>
					{ ! data.wanted && __( 'Off', 'pressbastion' ) }
					{ data.wanted && live && __( 'Live', 'pressbastion' ) }
					{ data.wanted && ! live && __( 'Delayed', 'pressbastion' ) }
				</Badge>{ ' ' }
				{ line }
			</p>
			{ data.licensed && data.reason === 'modified' && (
				<Notice status="warning" isDismissible={ false }>
					{ __( 'This copy of the plugin has modified files, so PressBastion is sending it the delayed rules without the blocklist. Reinstall the plugin, then press "Update now". See Settings > Plugin files.', 'pressbastion' ) }
				</Notice>
			) }
			{ data.last_error && (
				<Notice status="warning" isDismissible={ false }>
					{ sprintf(
						/* translators: %s: technical reason */
						__( 'The last update did not get through: %s The rules already downloaded stay in use.', 'pressbastion' ),
						data.last_error
					) }
				</Notice>
			) }
			{ data.wanted && ! live && <ProHint>{ __( 'This site gets new rules 30 days after release. Pro gets them the same day, plus the shared attacker blocklist.', 'pressbastion' ) }</ProHint> }
			{ data.wanted && (
				<dl className="pb-facts">
					<div>
						<dt>{ __( 'Rules from updates', 'pressbastion' ) }</dt>
						<dd>{ data.rules }</dd>
					</div>
					<div>
						<dt>{ __( 'Blocklisted addresses', 'pressbastion' ) }</dt>
						<dd>{ live ? data.blocklist : __( 'Pro only', 'pressbastion' ) }</dd>
					</div>
					<div>
						<dt>{ __( 'Last updated', 'pressbastion' ) }</dt>
						<dd>{ data.fetched_at ? formatTime( data.fetched_at ) : __( 'Not yet', 'pressbastion' ) }</dd>
					</div>
				</dl>
			) }
			<div className="pb-btnrow">
				{ data.wanted && (
					<Button variant="secondary" isBusy={ busy } disabled={ busy } onClick={ () => send( { refresh: true }, __( 'Rules updated.', 'pressbastion' ) ) }>
						{ __( 'Update now', 'pressbastion' ) }
					</Button>
				) }
				{ ! data.licensed && ! data.opted_in && (
					<Button variant="primary" isBusy={ busy } disabled={ busy } onClick={ () => send( { enabled: true }, __( 'Rule updates are on.', 'pressbastion' ) ) }>
						{ __( 'Turn rule updates on', 'pressbastion' ) }
					</Button>
				) }
				{ ! data.licensed && data.opted_in && (
					<Button variant="tertiary" disabled={ busy } onClick={ () => send( { enabled: false }, __( 'Rule updates are off.', 'pressbastion' ) ) }>
						{ __( 'Turn off', 'pressbastion' ) }
					</Button>
				) }
			</div>
			{ ! data.licensed && (
				<p className="pb-muted pb-small">
					{ sprintf(
						/* translators: %s: host name */
						__( 'When on, the plugin contacts %s once a day and sends this site’s address and the plugin and WordPress version numbers. Nothing is sent while it is off.', 'pressbastion' ),
						data.store
					) }
				</p>
			) }
		</div>
	);
}

export default function Firewall( { notify } ) {
	const { data, error, loading, setData } = useResource( '/firewall' );
	const [ view, setView ] = useState( 'rules' );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const setMode = ( mode ) => {
		const previous = data;
		setData( { ...data, mode } );
		post( '/firewall', { mode } )
			.then( setData )
			.catch( ( e ) => {
				setData( previous );
				notify( errorText( e ) );
			} );
	};

	const addIp = ( list, value, note ) =>
		post( '/firewall/ips', { list, value, note } )
			.then( ( saved ) => {
				setData( saved );
				notify( __( 'Address added.', 'pressbastion' ) );
				return true;
			} )
			.catch( ( e ) => {
				notify( errorText( e ) );
				return false;
			} );

	const removeIp = ( list, value ) =>
		del( '/firewall/ips', { list, value } )
			.then( setData )
			.catch( ( e ) => notify( errorText( e ) ) );

	const current = modes.find( ( m ) => m.id === data.mode );

	return (
		<>
			<PageHead
				title={ __( 'Firewall', 'pressbastion' ) }
				intro={ __( 'Checks each request for the patterns attackers use. Signed-in editors and administrators are not inspected, so normal publishing is never blocked.', 'pressbastion' ) }
			/>

			{ data.overridden && (
				<Notice status="warning" isDismissible={ false }>
					{ __( 'The firewall is switched off by PRESSBASTION_DISABLE_FIREWALL in wp-config.php. Remove that line to turn it back on.', 'pressbastion' ) }
				</Notice>
			) }

			<Card title={ __( 'Rule updates', 'pressbastion' ) }>
				<RuleUpdates notify={ notify } onRules={ () => get( '/firewall' ).then( setData ).catch( () => {} ) } />
			</Card>

			<Card>
				<div className="pb-modes" role="radiogroup" aria-label={ __( 'Firewall mode', 'pressbastion' ) }>
					{ modes.map( ( m ) => (
						<button
							key={ m.id }
							type="button"
							role="radio"
							aria-checked={ data.mode === m.id }
							className={ 'pb-mode' + ( data.mode === m.id ? ' is-active' : '' ) }
							onClick={ () => setMode( m.id ) }
						>
							{ m.label }
						</button>
					) ) }
				</div>
				<p className="pb-modes__text">{ current.text }</p>
				<p className="pb-muted">
					{ sprintf(
						/* translators: 1: blocked count, 2: recorded count */
						__( 'Last 24 hours: %1$d blocked, %2$d recorded.', 'pressbastion' ),
						data.stats.blocked,
						data.stats.logged
					) }
				</p>
			</Card>

			<div className="pb-subnav" role="tablist">
				{ views.map( ( v ) => (
					<button
						key={ v.id }
						type="button"
						role="tab"
						aria-selected={ view === v.id }
						className={ 'pb-subtab' + ( view === v.id ? ' is-active' : '' ) }
						onClick={ () => setView( v.id ) }
					>
						{ v.label }
					</button>
				) ) }
			</div>

			{ view === 'rules' && <Rules data={ data } setData={ setData } notify={ notify } /> }

			{ view === 'log' && <Log myIp={ data.my_ip } onBlock={ ( ip ) => addIp( 'block', ip, __( 'Blocked from the firewall log', 'pressbastion' ) ) } /> }

			{ view === 'ips' && (
				<>
					<p className="pb-muted">
						{ sprintf(
							/* translators: %s: IP address */
							__( 'Your address is %s. Use a range such as 203.0.113.0/24 to cover a whole network.', 'pressbastion' ),
							data.my_ip || '—'
						) }
					</p>
					<AddressList
						title={ __( 'Block list', 'pressbastion' ) }
						intro={ __( 'These addresses are refused on every request, in every firewall mode.', 'pressbastion' ) }
						list="block"
						entries={ data.blocklist }
						onAdd={ addIp }
						onRemove={ removeIp }
					/>
					<AddressList
						title={ __( 'Allow list', 'pressbastion' ) }
						intro={ __( 'These addresses skip the firewall. Add your office or monitoring service here, and nothing else.', 'pressbastion' ) }
						list="allow"
						entries={ data.allowlist }
						onAdd={ addIp }
						onRemove={ removeIp }
					/>
				</>
			) }
		</>
	);
}
