import { Button, ExternalLink, Notice, Spinner } from '@wordpress/components';
import { useEffect, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';

/* Does this site have a working Pro licence? Follows changes made on the Pro screen. */
export function usePro() {
	const [ pro, setPro ] = useState( !! window.pressBastion?.pro );
	useEffect( () => {
		const update = () => setPro( !! window.pressBastion?.pro );
		window.addEventListener( 'pressbastion-licence', update );
		return () => window.removeEventListener( 'pressbastion-licence', update );
	}, [] );
	return pro;
}

export const proUrl = () => window.pressBastion?.proUrl || 'https://pressbastion.com/#pricing';

/* One line, in context, saying what Pro adds here. Shown only without a licence. */
export function ProHint( { children } ) {
	const pro = usePro();
	if ( pro ) {
		return null;
	}
	return (
		<p className="pb-prohint">
			<span className="pb-prohint__tag">{ __( 'Pro', 'pressbastion' ) }</span> { children } <ExternalLink href={ proUrl() }>{ __( 'See plans', 'pressbastion' ) }</ExternalLink>
		</p>
	);
}

const HIDE_KEY = 'pressbastion-upsell-hidden-until';

/* The dashboard card. "Not now" hides it for 60 days in this browser. */
export function ProCard( { go } ) {
	const pro = usePro();
	const [ hidden, setHidden ] = useState( () => {
		try {
			return Number( window.localStorage.getItem( HIDE_KEY ) || 0 ) > Date.now();
		} catch ( e ) {
			return false;
		}
	} );
	if ( pro || hidden ) {
		return null;
	}
	const hide = () => {
		try {
			window.localStorage.setItem( HIDE_KEY, String( Date.now() + 60 * 24 * 60 * 60 * 1000 ) );
		} catch ( e ) {}
		setHidden( true );
	};
	return (
		<section className="pb-procard" aria-label={ __( 'PressBastion Pro', 'pressbastion' ) }>
			<div>
				<p className="pb-procard__title">{ __( 'Stay ahead of new attacks with Pro', 'pressbastion' ) }</p>
				<ul>
					<li>{ __( 'Firewall rules and malware signatures the day they are released, not 30 days later', 'pressbastion' ) }</li>
					<li>{ __( 'Attackers seen on other PressBastion sites blocked before they reach yours', 'pressbastion' ) }</li>
					<li>{ __( 'A copy of your activity log kept off your site, where a break-in cannot erase it', 'pressbastion' ) }</li>
				</ul>
				<p className="pb-muted">{ __( 'One flat yearly price covers all your sites.', 'pressbastion' ) }</p>
			</div>
			<div className="pb-procard__actions">
				<Button variant="primary" href={ proUrl() } target="_blank" rel="noopener noreferrer">
					{ __( 'See plans', 'pressbastion' ) }
				</Button>
				<Button variant="secondary" onClick={ () => go( 'pro' ) }>
					{ __( 'I have a licence key', 'pressbastion' ) }
				</Button>
				<Button variant="link" onClick={ hide }>
					{ __( 'Not now', 'pressbastion' ) }
				</Button>
			</div>
		</section>
	);
}

export function Card( { title, action, children, className = '' } ) {
	return (
		<section className={ 'pb-card ' + className }>
			{ ( title || action ) && (
				<div className="pb-card__head">
					{ title && <h2 className="pb-card__title">{ title }</h2> }
					{ action }
				</div>
			) }
			{ children }
		</section>
	);
}

export function PageHead( { title, intro, action } ) {
	return (
		<div className="pb-pagehead">
			<div>
				<h1 className="pb-pagehead__title">{ title }</h1>
				{ intro && <p className="pb-pagehead__intro">{ intro }</p> }
			</div>
			{ action }
		</div>
	);
}

export function Loading() {
	return (
		<div className="pb-loading" role="status">
			<Spinner />
			<span className="screen-reader-text">{ __( 'Loading', 'pressbastion' ) }</span>
		</div>
	);
}

export function Failure( { message } ) {
	return (
		<Notice status="error" isDismissible={ false }>
			{ message }
		</Notice>
	);
}

export function Badge( { children, tone = 'neutral' } ) {
	return <span className={ 'pb-badge pb-badge--' + tone }>{ children }</span>;
}

const eventLabels = {
	login_success: __( 'Sign-in', 'pressbastion' ),
	login_failed: __( 'Failed sign-in', 'pressbastion' ),
	lockout: __( 'Lockout', 'pressbastion' ),
	plugin_activated: __( 'Plugin on', 'pressbastion' ),
	plugin_deactivated: __( 'Plugin off', 'pressbastion' ),
	user_created: __( 'New user', 'pressbastion' ),
	role_changed: __( 'Role change', 'pressbastion' ),
	hardening_changed: __( 'Hardening', 'pressbastion' ),
	admin_created: __( 'New administrator', 'pressbastion' ),
	firewall_mode: __( 'Firewall', 'pressbastion' ),
	firewall_rule: __( 'Firewall', 'pressbastion' ),
	ip_list: __( 'Address list', 'pressbastion' ),
	integrity_failed: __( 'Files changed', 'pressbastion' ),
	scan_found: __( 'Scan result', 'pressbastion' ),
	vuln_found: __( 'Vulnerability', 'pressbastion' ),
	rate_limited: __( 'Rate limit', 'pressbastion' ),
	rate_changed: __( 'Rate limiting', 'pressbastion' ),
	scan_clean: __( 'Scan clean', 'pressbastion' ),
	scan_deleted: __( 'File deleted', 'pressbastion' ),
	licence_activated: __( 'Licence', 'pressbastion' ),
	licence_removed: __( 'Licence', 'pressbastion' ),
	licence_problem: __( 'Licence', 'pressbastion' ),
	twofactor_enabled: __( 'Two-factor on', 'pressbastion' ),
	twofactor_disabled: __( 'Two-factor off', 'pressbastion' ),
	twofactor_reset: __( 'Two-factor reset', 'pressbastion' ),
	twofactor_failed: __( 'Wrong code', 'pressbastion' ),
	twofactor_paused: __( 'Wrong codes', 'pressbastion' ),
	twofactor_recovery: __( 'Recovery codes', 'pressbastion' ),
	twofactor_policy: __( 'Two-factor rules', 'pressbastion' ),
};

export const eventLabel = ( event ) => eventLabels[ event ] || event;

export const severityTone = ( severity ) =>
	( { warning: 'warn', notice: 'note' } )[ severity ] || 'neutral';

export const formatTime = ( iso ) => {
	const d = new Date( iso );
	return isNaN( d ) ? iso : d.toLocaleString( undefined, { dateStyle: 'medium', timeStyle: 'short' } );
};
