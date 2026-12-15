import { useEffect, useState } from '@wordpress/element';
import { Button, Notice, TextControl, ToggleControl } from '@wordpress/components';
import { __, sprintf } from '@wordpress/i18n';

import { del, post, errorText, useResource } from '../api';
import { Badge, Card, Failure, Loading, PageHead, formatTime } from '../ui';

/*
 * Pro is not a second plugin and a key does not unlock code here. A licence
 * tells PressBastion's servers that this site may use the services they run.
 * Those services are listed below, each marked Live or In development.
 */
const features = [
	{
		title: __( 'Live firewall rules', 'pressbastion' ),
		text: __( 'New firewall rules the day they are published. Free sites that switch rule updates on receive them 30 days later.', 'pressbastion' ),
		live: true,
	},
	{
		title: __( 'Attacker blocklist', 'pressbastion' ),
		text: __( 'Addresses seen attacking other PressBastion sites are refused before they try yours. You can choose to report your own attackers in return.', 'pressbastion' ),
		live: true,
	},
	{
		title: __( 'Live malware signatures', 'pressbastion' ),
		text: __( 'New signatures for the malware scanner the day they are released. Free sites that switch on rule updates get them 30 days later.', 'pressbastion' ),
		live: true,
	},
	{
		title: __( 'Country blocking', 'pressbastion' ),
		text: __( 'A choice of which countries may reach your login page.', 'pressbastion' ),
	},
	{
		title: __( 'Off-site audit log', 'pressbastion' ),
		text: __( 'A copy of your activity log kept away from your site, so a break-in cannot erase its own tracks.', 'pressbastion' ),
		live: true,
	},
	{
		title: __( 'Many sites, one dashboard', 'pressbastion' ),
		text: __( 'See every site you manage in one place and send clients reports with your logo.', 'pressbastion' ),
	},
];

function Fact( { label, children } ) {
	return (
		<div>
			<dt>{ label }</dt>
			<dd>{ children }</dd>
		</div>
	);
}

function Licence( { notify } ) {
	const { data, error, loading, setData } = useResource( '/licence' );
	const isPro = !! ( data && data.pro );
	// Tell the rest of the screens (header button, hints) when the licence changes.
	useEffect( () => {
		if ( data && window.pressBastion && window.pressBastion.pro !== isPro ) {
			window.pressBastion.pro = isPro;
			window.dispatchEvent( new Event( 'pressbastion-licence' ) );
		}
	}, [ data, isPro ] );
	const [ key, setKey ] = useState( '' );
	const [ busy, setBusy ] = useState( '' );
	const [ problem, setProblem ] = useState( '' );
	const [ confirming, setConfirming ] = useState( false );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const run = ( name, promise, done ) => {
		setBusy( name );
		setProblem( '' );
		promise
			.then( ( fresh ) => {
				setData( fresh );
				done( fresh );
			} )
			.catch( ( e ) => setProblem( errorText( e ) ) )
			.finally( () => setBusy( '' ) );
	};

	const activate = ( event ) => {
		event.preventDefault();
		run( 'activate', post( '/licence', { key } ), () => {
			setKey( '' );
			notify( __( 'Licence activated.', 'pressbastion' ) );
		} );
	};

	const check = () =>
		run( 'check', post( '/licence/check' ), ( fresh ) =>
			notify( fresh.last_error ? fresh.last_error : __( 'Licence checked.', 'pressbastion' ) )
		);

	const remove = () =>
		run( 'remove', del( '/licence' ), () => {
			setConfirming( false );
			notify( __( 'Licence removed from this site.', 'pressbastion' ) );
		} );

	// No key yet.
	if ( data.state === 'none' ) {
		return (
			<form className="pb-licence" onSubmit={ activate }>
				<p>
					{ __( 'Have a Pro licence? Paste the key from your purchase email or your account.', 'pressbastion' ) }{ ' ' }
					<a href={ data.account_url } target="_blank" rel="noreferrer">
						{ __( 'Open your account', 'pressbastion' ) }
					</a>
				</p>
				<div className="pb-licence__field">
					<TextControl
						__nextHasNoMarginBottom
						__next40pxDefaultSize
						label={ __( 'Licence key', 'pressbastion' ) }
						placeholder="PB-XXXXX-XXXXX-XXXXX-XXXXX"
						value={ key }
						onChange={ setKey }
						autoComplete="off"
						spellCheck={ false }
						maxLength={ 40 }
					/>
				</div>
				{ problem && (
					<Notice status="error" isDismissible={ false }>
						{ problem }
					</Notice>
				) }
				<div>
					<Button variant="primary" type="submit" isBusy={ busy === 'activate' } disabled={ !! busy || key.trim().length < 26 }>
						{ __( 'Activate', 'pressbastion' ) }
					</Button>
				</div>
				<p className="pb-muted pb-small">
					{ sprintf(
						/* translators: 1: host name of the licence server, 2: this site's address */
						__( 'Activating sends the key, this site’s address (%2$s) and the plugin and WordPress version numbers to %1$s, and then checks the licence once a day. Nothing is sent while no key is entered.', 'pressbastion' ),
						data.store,
						data.site
					) }
				</p>
			</form>
		);
	}

	const active = data.state === 'active';

	return (
		<div className="pb-licence">
			<p>
				{ active ? (
					<Badge tone="accent">{ __( 'Active', 'pressbastion' ) }</Badge>
				) : (
					<Badge tone="warn">{ __( 'Not working', 'pressbastion' ) }</Badge>
				) }{ ' ' }
				{ active
					? __( 'This site has a working Pro licence.', 'pressbastion' )
					: __( 'This site’s Pro licence is not working.', 'pressbastion' ) }
			</p>

			{ ! active && (
				<Notice status="warning" isDismissible={ false }>
					{ data.message }
				</Notice>
			) }
			{ active && data.last_error && (
				<Notice status="warning" isDismissible={ false }>
					{ sprintf(
						/* translators: 1: technical reason, 2: date and time */
						__( 'The last check did not get through: %1$s Pro stays on until %2$s, and the plugin tries again each day.', 'pressbastion' ),
						data.last_error,
						formatTime( data.valid_until )
					) }
				</Notice>
			) }
			{ problem && (
				<Notice status="error" isDismissible={ false }>
					{ problem }
				</Notice>
			) }

			<dl className="pb-facts">
				<Fact label={ __( 'Key', 'pressbastion' ) }>
					<span className="pb-mono">{ data.key_hint }</span>
				</Fact>
				{ data.plan_name && <Fact label={ __( 'Plan', 'pressbastion' ) }>{ data.plan_name }</Fact> }
				{ data.plan_name && (
					<Fact label={ __( 'Sites', 'pressbastion' ) }>
						{ data.sites_limit === 0
							? sprintf(
									/* translators: %d: number of sites */
									__( '%d used, unlimited', 'pressbastion' ),
									data.sites_used
							  )
							: sprintf(
									/* translators: 1: sites used, 2: sites allowed */
									__( '%1$d of %2$d used', 'pressbastion' ),
									data.sites_used,
									data.sites_limit
							  ) }
					</Fact>
				) }
				{ data.expires_at && (
					<Fact label={ data.auto_renew ? __( 'Renews', 'pressbastion' ) : __( 'Ends', 'pressbastion' ) }>
						{ formatTime( data.expires_at ) }
					</Fact>
				) }
				{ data.checked_at && <Fact label={ __( 'Last checked', 'pressbastion' ) }>{ formatTime( data.checked_at ) }</Fact> }
			</dl>

			{ confirming ? (
				<div className="pb-confirm">
					<p className="pb-strong">{ __( 'Remove the licence from this site?', 'pressbastion' ) }</p>
					<p className="pb-muted">
						{ __( 'Pro switches off here and the site is freed on your licence, so you can use the key on another site.', 'pressbastion' ) }
					</p>
					<div className="pb-btnrow">
						<Button variant="primary" isDestructive isBusy={ busy === 'remove' } disabled={ !! busy } onClick={ remove }>
							{ __( 'Remove licence', 'pressbastion' ) }
						</Button>
						<Button variant="tertiary" disabled={ !! busy } onClick={ () => setConfirming( false ) }>
							{ __( 'Cancel', 'pressbastion' ) }
						</Button>
					</div>
				</div>
			) : (
				<div className="pb-btnrow">
					<Button variant="secondary" isBusy={ busy === 'check' } disabled={ !! busy } onClick={ check }>
						{ __( 'Check now', 'pressbastion' ) }
					</Button>
					<Button variant="secondary" href={ data.account_url } target="_blank" rel="noreferrer">
						{ __( 'Open your account', 'pressbastion' ) }
					</Button>
					<Button variant="tertiary" isDestructive disabled={ !! busy } onClick={ () => setConfirming( true ) }>
						{ __( 'Remove from this site', 'pressbastion' ) }
					</Button>
				</div>
			) }
		</div>
	);
}

/* What a licensed site sends back: attack reports, and optionally its activity log. */
function Sharing( { notify } ) {
	const { data, error, loading, setData } = useResource( '/sharing' );
	const [ busy, setBusy ] = useState( false );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}
	if ( ! data.pro ) {
		return <p className="pb-muted">{ __( 'These switch on with a working Pro licence.', 'pressbastion' ) }</p>;
	}

	const send = ( body, message ) => {
		setBusy( true );
		post( '/sharing', body )
			.then( ( fresh ) => {
				setData( fresh );
				notify( fresh.last_error ? fresh.last_error : message );
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( false ) );
	};

	return (
		<div className="pb-licence">
			<ToggleControl
				__nextHasNoMarginBottom
				label={ __( 'Report attackers to the PressBastion blocklist', 'pressbastion' ) }
				help={ sprintf(
					/* translators: %s: host name */
					__( 'Off until you switch it on. Once an hour, sends %s the IP addresses this site locked out or blocked, with a count of each, and nothing else. An address is blocked for all Pro sites once several unrelated customers report it, so reporting is how the shared blocklist is built.', 'pressbastion' ),
					data.store
				) }
				checked={ data.attacks }
				disabled={ busy }
				onChange={ ( on ) => send( { attacks: on }, on ? __( 'Attack reports are on.', 'pressbastion' ) : __( 'Attack reports are off.', 'pressbastion' ) ) }
			/>
			<ToggleControl
				__nextHasNoMarginBottom
				label={ __( 'Keep an off-site copy of the activity log', 'pressbastion' ) }
				help={ __( 'Copies activity-log entries written from the moment you switch this on to your PressBastion account, where they are kept for 90 days. Nothing written earlier, or while this is off, is sent. Entries include usernames and addresses, so this is off until you switch it on. Someone who breaks in cannot erase the copy.', 'pressbastion' ) }
				checked={ data.log }
				disabled={ busy }
				onChange={ ( on ) => send( { log: on, sync: on }, on ? __( 'The off-site copy is on.', 'pressbastion' ) : __( 'The off-site copy is off. Entries already copied stay in your account.', 'pressbastion' ) ) }
			/>
			{ data.last_error && (
				<Notice status="warning" isDismissible={ false }>
					{ data.last_error }
				</Notice>
			) }
			<div className="pb-btnrow">
				<Button variant="secondary" isBusy={ busy } disabled={ busy || ( ! data.attacks && ! data.log ) } onClick={ () => send( { sync: true }, __( 'Sent.', 'pressbastion' ) ) }>
					{ __( 'Send now', 'pressbastion' ) }
				</Button>
				<span className="pb-muted">
					{ data.synced_at
						? sprintf(
								/* translators: %s: date and time */
								__( 'Last sent %s.', 'pressbastion' ),
								formatTime( data.synced_at )
						  )
						: __( 'Nothing sent yet.', 'pressbastion' ) }{ ' ' }
					{ data.attacks &&
						sprintf(
							/* translators: %d: number of addresses */
							__( 'Addresses waiting: %d.', 'pressbastion' ),
							data.waiting
						) }
				</span>
			</div>
		</div>
	);
}

export default function Pro( { notify } ) {
	return (
		<>
			<PageHead
				title={ __( 'PressBastion Pro', 'pressbastion' ) }
				intro={ __( 'Everything on the other tabs is free and stays free. Pro adds live threat updates and services that run on PressBastion’s servers, switched on with a licence key in this same plugin.', 'pressbastion' ) }
				action={
					<Button variant="primary" href={ window.pressBastion?.proUrl } target="_blank" rel="noreferrer">
						{ __( 'See plans', 'pressbastion' ) }
					</Button>
				}
			/>

			<Card title={ __( 'Licence', 'pressbastion' ) }>
				<Licence notify={ notify } />
			</Card>

			<Card title={ __( 'Shared protection', 'pressbastion' ) }>
				<Sharing notify={ notify } />
			</Card>

			<div className="pb-sectionhead">
				<h2>{ __( 'What Pro adds', 'pressbastion' ) }</h2>
				<p className="pb-muted">
					{ __( 'Services marked Live work now on a licensed site; see Firewall > Rule updates. The rest are in development, and a licence activated here is ready for each one as it arrives.', 'pressbastion' ) }
				</p>
			</div>
			<div className="pb-grid">
				{ features.map( ( f ) => (
					<Card key={ f.title } title={ f.title } action={ f.live ? <Badge tone="accent">{ __( 'Live', 'pressbastion' ) }</Badge> : <Badge>{ __( 'In development', 'pressbastion' ) }</Badge> }>
						<p className="pb-muted">{ f.text }</p>
					</Card>
				) ) }
			</div>
		</>
	);
}
