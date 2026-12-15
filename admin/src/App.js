import { useCallback, useEffect, useMemo, useState } from '@wordpress/element';
import { applyFilters } from '@wordpress/hooks';
import { usePro } from './ui';
import { __ } from '@wordpress/i18n';
import { Snackbar } from '@wordpress/components';

import Dashboard from './screens/Dashboard';
import Firewall from './screens/Firewall';
import Scanner from './screens/Scanner';
import Traffic from './screens/Traffic';
import Hardening from './screens/Hardening';
import Login from './screens/Login';
import TwoFactor from './screens/TwoFactor';
import Activity from './screens/Activity';
import Settings from './screens/Settings';
import Pro from './screens/Pro';

const baseScreens = [
	{ id: 'dashboard', label: __( 'Dashboard', 'pressbastion' ), component: Dashboard },
	{ id: 'firewall', label: __( 'Firewall', 'pressbastion' ), component: Firewall },
	{ id: 'scanner', label: __( 'Scanner', 'pressbastion' ), component: Scanner },
	{ id: 'traffic', label: __( 'Traffic', 'pressbastion' ), component: Traffic },
	{ id: 'hardening', label: __( 'Hardening', 'pressbastion' ), component: Hardening },
	{ id: 'login', label: __( 'Login protection', 'pressbastion' ), component: Login },
	{ id: 'two-factor', label: __( 'Two-factor', 'pressbastion' ), component: TwoFactor },
	{ id: 'activity', label: __( 'Activity log', 'pressbastion' ), component: Activity },
	{ id: 'settings', label: __( 'Settings', 'pressbastion' ), component: Settings },
	{ id: 'pro', label: __( 'Pro', 'pressbastion' ), component: Pro },
];

const fromHash = () => window.location.hash.replace( /^#\/?/, '' );

export default function App() {
	/*
	 * Extension point. An add-on adds, replaces or removes screens:
	 *
	 *   wp.hooks.addFilter( 'pressbastion.screens', 'my-addon', ( screens ) => [ ...screens, { id, label, component } ] );
	 *
	 * Each component receives { go, notify } as props.
	 */
	const screens = useMemo( () => applyFilters( 'pressbastion.screens', baseScreens ), [] );

	const [ active, setActive ] = useState( () => {
		const wanted = fromHash();
		return screens.some( ( s ) => s.id === wanted ) ? wanted : screens[ 0 ].id;
	} );
	const [ toast, setToast ] = useState( null );

	const go = useCallback( ( id ) => {
		setActive( id );
		window.history.replaceState( null, '', '#/' + id );
	}, [] );

	const notify = useCallback( ( message ) => setToast( { message, key: Date.now() } ), [] );

	useEffect( () => {
		const onHash = () => {
			const wanted = fromHash();
			if ( screens.some( ( s ) => s.id === wanted ) ) {
				setActive( wanted );
			}
		};
		window.addEventListener( 'hashchange', onHash );
		return () => window.removeEventListener( 'hashchange', onHash );
	}, [ screens ] );

	const current = screens.find( ( s ) => s.id === active ) || screens[ 0 ];
	const Screen = current.component;
	const version = window.pressBastion?.version;
	const pro = usePro();

	return (
		<div className="pb-app">
			<header className="pb-header">
				<div className="pb-header__inner">
					<div className="pb-brand">
						<svg aria-hidden="true" width="26" height="26" viewBox="0 0 24 24">
							<path d="M12 2 20 5v6c0 5-3.4 9.2-8 11-4.6-1.8-8-6-8-11V5l8-3Z" fill="#F2B33D" />
							<path d="M8.5 11.5 11 14l4.5-5" fill="none" stroke="#0B0D0C" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
						</svg>
						<span className="pb-brand__name">PressBastion</span>
						{ version && <span className="pb-brand__version">{ version }</span> }
					</div>
					{ ! pro && (
						<a className="pb-getpro" href={ window.pressBastion?.proUrl } target="_blank" rel="noopener noreferrer">
							{ __( 'Get Pro', 'pressbastion' ) }
						</a>
					) }
					<nav className="pb-tabs" aria-label={ __( 'PressBastion sections', 'pressbastion' ) }>
						{ screens.map( ( s ) => (
							<button
								key={ s.id }
								type="button"
								className={ 'pb-tab' + ( s.id === current.id ? ' is-active' : '' ) }
								aria-current={ s.id === current.id ? 'page' : undefined }
								onClick={ () => go( s.id ) }
							>
								{ s.label }
							</button>
						) ) }
					</nav>
				</div>
			</header>

			<main className="pb-main">
				<Screen go={ go } notify={ notify } />
			</main>

			{ toast && (
				<div className="pb-toast">
					<Snackbar key={ toast.key } onRemove={ () => setToast( null ) }>
						{ toast.message }
					</Snackbar>
				</div>
			) }
		</div>
	);
}
