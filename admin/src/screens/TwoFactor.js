import { useEffect, useState } from '@wordpress/element';
import { Button, CheckboxControl, SearchControl } from '@wordpress/components';
import { __, sprintf } from '@wordpress/i18n';

import { get, post, errorText } from '../api';
import { Badge, Card, Failure, Loading, PageHead, formatTime } from '../ui';
import MyTwoFactor from '../MyTwoFactor';

const PER_PAGE = 20;

export default function TwoFactor( { notify } ) {
	const [ data, setData ] = useState( null );
	const [ error, setError ] = useState( '' );
	const [ page, setPage ] = useState( 1 );
	const [ search, setSearch ] = useState( '' );
	const [ query, setQuery ] = useState( '' );
	const [ roles, setRoles ] = useState( null );
	const [ busy, setBusy ] = useState( '' );
	const [ confirming, setConfirming ] = useState( 0 );

	const path = `/2fa?page=${ page }&search=${ encodeURIComponent( query ) }`;

	const load = () =>
		get( path )
			.then( ( fresh ) => {
				setData( fresh );
				setError( '' );
			} )
			.catch( ( e ) => setError( errorText( e ) ) );

	useEffect( () => {
		load();
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [ path ] );

	// Search as the person types, after a short pause.
	useEffect( () => {
		const timer = setTimeout( () => {
			setPage( 1 );
			setQuery( search.trim() );
		}, 300 );
		return () => clearTimeout( timer );
	}, [ search ] );

	useEffect( () => {
		if ( data && roles === null ) {
			setRoles( data.roles.filter( ( r ) => r.required ).map( ( r ) => r.id ) );
		}
	}, [ data, roles ] );

	if ( error && ! data ) {
		return <Failure message={ error } />;
	}
	if ( ! data || roles === null ) {
		return <Loading />;
	}

	const savePolicy = () => {
		setBusy( 'policy' );
		post( path, { required_roles: roles } )
			.then( ( fresh ) => {
				setData( fresh );
				notify( __( 'Saved.', 'pressbastion' ) );
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( '' ) );
	};

	const resetUser = ( user ) => {
		setBusy( 'reset' );
		post( `/2fa/users/${ user.id }/reset` )
			.then( () => load() )
			.then( () =>
				notify(
					sprintf(
						/* translators: %s: username */
						__( 'Two-factor login reset for %s.', 'pressbastion' ),
						user.login
					)
				)
			)
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => {
				setBusy( '' );
				setConfirming( 0 );
			} );
	};

	const { coverage, users } = data;
	const pages = Math.max( 1, Math.ceil( users.total / PER_PAGE ) );

	return (
		<>
			<PageHead
				title={ __( 'Two-factor login', 'pressbastion' ) }
				intro={ __( 'After the password, signing in asks for a 6-digit code from an app on the person’s phone. A stolen password on its own no longer gets anyone in.', 'pressbastion' ) }
			/>

			<Card title={ __( 'Your account', 'pressbastion' ) }>
				<MyTwoFactor notify={ notify } onChange={ load } />
			</Card>

			{ ! data.overridden && (
				<>
					<Card title={ __( 'Who must use it', 'pressbastion' ) }>
						<p className="pb-muted">
							{ __( 'Anyone can switch two-factor on for their own account, under Users > Two-factor login. People in the roles you tick here have to: the dashboard sends them to set-up until it is done. That includes you.', 'pressbastion' ) }
						</p>
						<div className="pb-checks pb-checks--grid">
							{ data.roles.map( ( role ) => (
								<CheckboxControl
									key={ role.id }
									__nextHasNoMarginBottom
									label={ role.name }
									checked={ roles.includes( role.id ) }
									onChange={ ( checked ) =>
										setRoles( checked ? [ ...roles, role.id ] : roles.filter( ( id ) => id !== role.id ) )
									}
								/>
							) ) }
						</div>
						<div className="pb-actions">
							<Button variant="primary" isBusy={ busy === 'policy' } disabled={ !! busy } onClick={ savePolicy }>
								{ __( 'Save changes', 'pressbastion' ) }
							</Button>
						</div>
					</Card>

					<Card className="pb-card--flush">
						<div className="pb-pad">
							<div className="pb-card__head">
								<h2 className="pb-card__title">{ __( 'People', 'pressbastion' ) }</h2>
								<span className={ coverage.admins_on < coverage.admins ? 'pb-strong' : 'pb-muted' }>
									{ sprintf(
										/* translators: 1: number using two-factor, 2: number of administrators */
										__( '%1$d of %2$d administrators use two-factor login', 'pressbastion' ),
										coverage.admins_on,
										coverage.admins
									) }
								</span>
							</div>
							<SearchControl
								__nextHasNoMarginBottom
								label={ __( 'Search people', 'pressbastion' ) }
								placeholder={ __( 'Search by name, username or email', 'pressbastion' ) }
								value={ search }
								onChange={ setSearch }
							/>
						</div>
						<div className="pb-tablewrap">
							<table className="pb-table">
								<thead>
									<tr>
										<th scope="col">{ __( 'Person', 'pressbastion' ) }</th>
										<th scope="col">{ __( 'Role', 'pressbastion' ) }</th>
										<th scope="col">{ __( 'Two-factor', 'pressbastion' ) }</th>
										<th scope="col">
											<span className="screen-reader-text">{ __( 'Actions', 'pressbastion' ) }</span>
										</th>
									</tr>
								</thead>
								<tbody>
									{ users.items.length === 0 && (
										<tr>
											<td colSpan="4" className="pb-muted">
												{ __( 'Nobody matches that search.', 'pressbastion' ) }
											</td>
										</tr>
									) }
									{ users.items.map( ( user ) => (
										<tr key={ user.id }>
											<td>
												<span className="pb-strong">{ user.login }</span>
												{ user.is_me && <span className="pb-muted"> { __( '(you)', 'pressbastion' ) }</span> }
												{ user.name && user.name !== user.login && <div className="pb-muted">{ user.name }</div> }
											</td>
											<td>{ user.roles.join( ', ' ) || '—' }</td>
											<td>
												{ user.enabled ? (
													<>
														<Badge tone="accent">{ __( 'On', 'pressbastion' ) }</Badge>
														{ user.enabled_at && <div className="pb-muted">{ formatTime( user.enabled_at ) }</div> }
													</>
												) : (
													<>
														<Badge>{ __( 'Off', 'pressbastion' ) }</Badge>
														{ user.required && (
															<>
																{ ' ' }
																<Badge tone="warn">{ __( 'Required, not set up', 'pressbastion' ) }</Badge>
															</>
														) }
													</>
												) }
											</td>
											<td className="pb-nowrap">
												{ user.enabled && ! user.is_me && confirming !== user.id && (
													<Button variant="secondary" size="small" onClick={ () => setConfirming( user.id ) }>
														{ __( 'Reset', 'pressbastion' ) }
													</Button>
												) }
												{ confirming === user.id && (
													<span className="pb-btnrow">
														<Button
															variant="primary"
															size="small"
															isDestructive
															isBusy={ busy === 'reset' }
															disabled={ !! busy }
															onClick={ () => resetUser( user ) }
														>
															{ __( 'Remove two-factor', 'pressbastion' ) }
														</Button>
														<Button variant="tertiary" size="small" disabled={ !! busy } onClick={ () => setConfirming( 0 ) }>
															{ __( 'Cancel', 'pressbastion' ) }
														</Button>
													</span>
												) }
											</td>
										</tr>
									) ) }
								</tbody>
							</table>
						</div>
						{ pages > 1 && (
							<div className="pb-pager">
								<Button variant="secondary" disabled={ page <= 1 } onClick={ () => setPage( page - 1 ) }>
									{ __( 'Previous', 'pressbastion' ) }
								</Button>
								<span className="pb-muted">
									{ sprintf(
										/* translators: 1: current page, 2: total pages */
										__( 'Page %1$d of %2$d', 'pressbastion' ),
										page,
										pages
									) }
								</span>
								<Button variant="secondary" disabled={ page >= pages } onClick={ () => setPage( page + 1 ) }>
									{ __( 'Next', 'pressbastion' ) }
								</Button>
							</div>
						) }
					</Card>
				</>
			) }

			<Card title={ __( 'Lost phone, or locked out?', 'pressbastion' ) }>
				<p className="pb-muted">
					{ __( 'Someone else: use Reset above. They sign in with their password and set up again. Yourself: sign in with a recovery code. With no codes left, add this line to wp-config.php, sign in, set up again, then remove it:', 'pressbastion' ) }
				</p>
				<code className="pb-code">define( 'PRESSBASTION_DISABLE_TWO_FACTOR', true );</code>
				<p className="pb-muted pb-gap">
					{ __( 'Apps and scripts that sign in with a username and password (XML-RPC, some mobile apps) cannot enter a code. Give them an application password instead, under Users > Profile.', 'pressbastion' ) }
				</p>
			</Card>
		</>
	);
}
