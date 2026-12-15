import { useState } from '@wordpress/element';
import { Button, Notice } from '@wordpress/components';
import { __, _n, sprintf } from '@wordpress/i18n';

import { post, errorText, useResource } from '../api';
import { Badge, Card, Failure, Loading, ProCard, eventLabel, formatTime, severityTone } from '../ui';

function ScoreRing( { score } ) {
	const r = 52;
	const c = 2 * Math.PI * r;
	return (
		<svg
			className="pb-ring"
			width="132"
			height="132"
			viewBox="0 0 132 132"
			role="img"
			aria-label={ sprintf(
				/* translators: %d: score out of 100 */
				__( 'Protection score %d out of 100', 'pressbastion' ),
				score
			) }
		>
			<circle cx="66" cy="66" r={ r } fill="none" stroke="rgba(255,255,255,0.14)" strokeWidth="10" />
			<circle
				cx="66"
				cy="66"
				r={ r }
				fill="none"
				stroke="#F2B33D"
				strokeWidth="10"
				strokeLinecap="round"
				strokeDasharray={ c }
				strokeDashoffset={ c * ( 1 - score / 100 ) }
				transform="rotate(-90 66 66)"
			/>
			<text x="66" y="66" textAnchor="middle" dominantBaseline="central" className="pb-ring__num">
				{ score }
			</text>
		</svg>
	);
}

const verdict = ( score ) => {
	if ( score >= 100 ) {
		return __( 'Every recommended protection is on.', 'pressbastion' );
	}
	if ( score >= 60 ) {
		return __( 'Mostly protected. A few recommended settings are still off.', 'pressbastion' );
	}
	return __( 'Several recommended protections are off.', 'pressbastion' );
};

const firewallLabel = ( firewall ) => {
	if ( firewall.overridden || firewall.mode === 'off' ) {
		return __( 'Off', 'pressbastion' );
	}
	return firewall.mode === 'blocking' ? __( 'Blocking', 'pressbastion' ) : __( 'Learning', 'pressbastion' );
};

export default function Dashboard( { go, notify } ) {
	const { data, error, loading, reload } = useResource( '/status' );
	const [ busy, setBusy ] = useState( false );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const applyRecommended = () => {
		setBusy( true );
		Promise.all( [ post( '/hardening/recommended' ), post( '/login', { enabled: true } ) ] )
			.then( () => reload() )
			.then( () => notify( __( 'Recommended protections switched on.', 'pressbastion' ) ) )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( false ) );
	};

	const firewallOff = data.firewall.overridden || data.firewall.mode === 'off';
	const twoFactorGap = data.twofactor.overridden || data.twofactor.admins_on < data.twofactor.admins;

	return (
		<>
			{ data.integrity === 'modified' && (
				<Notice status="warning" isDismissible={ false } actions={ [ { label: __( 'See which files', 'pressbastion' ), onClick: () => go( 'settings' ) } ] }>
					{ __( 'PressBastion’s own files have been changed since they were released. If that was not you, it can mean a break-in.', 'pressbastion' ) }
				</Notice>
			) }
			{ data.vuln_open > 0 && (
				<Notice status="warning" isDismissible={ false } actions={ [ { label: __( 'See which', 'pressbastion' ), onClick: () => go( 'scanner' ) } ] }>
					{ sprintf(
						/* translators: %d: number of plugins or themes */
						_n( '%d installed item has a known vulnerability.', '%d installed items have known vulnerabilities.', data.vuln_open, 'pressbastion' ),
						data.vuln_open
					) }
				</Notice>
			) }
			{ data.scan_open > 0 && (
				<Notice status="warning" isDismissible={ false } actions={ [ { label: __( 'See the results', 'pressbastion' ), onClick: () => go( 'scanner' ) } ] }>
					{ sprintf(
						/* translators: %d: number of files */
						_n( 'The malware scan found %d file that needs a look.', 'The malware scan found %d files that need a look.', data.scan_open, 'pressbastion' ),
						data.scan_open
					) }
				</Notice>
			) }
			<ProCard go={ go } />
			<section className="pb-hero">
				<ScoreRing score={ data.score } />
				<div className="pb-hero__text">
					<p className="pb-hero__label">{ __( 'Protection score', 'pressbastion' ) }</p>
					<h1 className="pb-hero__title">{ verdict( data.score ) }</h1>
					{ data.quick_fix && (
						<Button variant="primary" className="pb-hero__btn" isBusy={ busy } disabled={ busy } onClick={ applyRecommended }>
							{ __( 'Switch on recommended protections', 'pressbastion' ) }
						</Button>
					) }
					{ ! data.quick_fix && firewallOff && (
						<Button variant="primary" className="pb-hero__btn" onClick={ () => go( 'firewall' ) }>
							{ __( 'Turn the firewall on', 'pressbastion' ) }
						</Button>
					) }
					{ ! data.quick_fix && ! firewallOff && twoFactorGap && (
						<Button variant="primary" className="pb-hero__btn" onClick={ () => go( 'two-factor' ) }>
							{ data.twofactor.mine
								? __( 'See who still needs two-factor login', 'pressbastion' )
								: __( 'Set up two-factor login', 'pressbastion' ) }
						</Button>
					) }
				</div>
			</section>

			<div className="pb-grid pb-grid--four">
				<Card
					title={ __( 'Hardening', 'pressbastion' ) }
					action={
						<Button variant="link" onClick={ () => go( 'hardening' ) }>
							{ __( 'Manage', 'pressbastion' ) }
						</Button>
					}
				>
					<p className="pb-stat">
						{ data.hardening.on }
						<span className="pb-stat__of">/ { data.hardening.total }</span>
					</p>
					<p className="pb-muted">{ __( 'protections switched on', 'pressbastion' ) }</p>
				</Card>

				<Card
					title={ __( 'Firewall', 'pressbastion' ) }
					action={
						<Button variant="link" onClick={ () => go( 'firewall' ) }>
							{ __( 'Manage', 'pressbastion' ) }
						</Button>
					}
				>
					<p className="pb-stat">{ firewallLabel( data.firewall ) }</p>
					<p className="pb-muted">
						{ sprintf(
							/* translators: 1: blocked count, 2: recorded count */
							__( '%1$d blocked, %2$d recorded in the last 24 hours', 'pressbastion' ),
							data.firewall.stats.blocked,
							data.firewall.stats.logged
						) }
					</p>
				</Card>

				<Card
					title={ __( 'Login protection', 'pressbastion' ) }
					action={
						<Button variant="link" onClick={ () => go( 'login' ) }>
							{ __( 'Manage', 'pressbastion' ) }
						</Button>
					}
				>
					<p className="pb-stat">
						{ data.login.enabled && ! data.login.overridden ? __( 'On', 'pressbastion' ) : __( 'Off', 'pressbastion' ) }
					</p>
					<p className="pb-muted">
						{ sprintf(
							/* translators: 1: attempts, 2: minutes */
							__( 'Lock out after %1$d failed sign-ins for %2$d minutes', 'pressbastion' ),
							data.login.max_attempts,
							data.login.lockout_minutes
						) }
					</p>
				</Card>

				<Card
					title={ __( 'Two-factor login', 'pressbastion' ) }
					action={
						<Button variant="link" onClick={ () => go( 'two-factor' ) }>
							{ __( 'Manage', 'pressbastion' ) }
						</Button>
					}
				>
					{ data.twofactor.overridden ? (
						<p className="pb-stat">{ __( 'Off', 'pressbastion' ) }</p>
					) : (
						<p className="pb-stat">
							{ data.twofactor.admins_on }
							<span className="pb-stat__of">/ { data.twofactor.admins }</span>
						</p>
					) }
					<p className="pb-muted">
						{ data.twofactor.overridden
							? __( 'Switched off in wp-config.php', 'pressbastion' )
							: __( 'administrators sign in with a code as well as a password', 'pressbastion' ) }
					</p>
				</Card>
			</div>

			<Card
				title={ __( 'Recent activity', 'pressbastion' ) }
				action={
					<Button variant="link" onClick={ () => go( 'activity' ) }>
						{ __( 'View all', 'pressbastion' ) }
					</Button>
				}
			>
				{ data.recent.length === 0 ? (
					<p className="pb-muted">{ __( 'Nothing recorded yet.', 'pressbastion' ) }</p>
				) : (
					<ul className="pb-feed">
						{ data.recent.map( ( row ) => (
							<li key={ row.id } className="pb-feed__row">
								<Badge tone={ severityTone( row.severity ) }>{ eventLabel( row.event ) }</Badge>
								<span className="pb-feed__msg">{ row.message }</span>
								<time className="pb-muted" dateTime={ row.time }>
									{ formatTime( row.time ) }
								</time>
							</li>
						) ) }
					</ul>
				) }
			</Card>
		</>
	);
}
