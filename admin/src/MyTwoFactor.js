import { useMemo, useState } from '@wordpress/element';
import { Button, CheckboxControl, Notice, TextControl } from '@wordpress/components';
import { __, sprintf } from '@wordpress/i18n';
import qrcode from 'qrcode-generator';

import { post, errorText, useResource } from './api';
import { Badge, Failure, Loading, formatTime } from './ui';

/**
 * The QR code is drawn here, in the browser. The secret is never sent to
 * another service to be turned into a picture.
 */
function QrCode( { value } ) {
	const { size, path } = useMemo( () => {
		const qr = qrcode( 0, 'M' );
		qr.addData( value );
		qr.make();
		const count = qr.getModuleCount();
		let d = '';
		for ( let row = 0; row < count; row++ ) {
			for ( let col = 0; col < count; col++ ) {
				if ( qr.isDark( row, col ) ) {
					d += `M${ col + 2 } ${ row + 2 }h1v1h-1z`;
				}
			}
		}
		return { size: count + 4, path: d };
	}, [ value ] );

	return (
		<svg
			className="pb-qr"
			viewBox={ `0 0 ${ size } ${ size }` }
			role="img"
			aria-label={ __( 'QR code to scan with your authenticator app', 'pressbastion' ) }
			shapeRendering="crispEdges"
		>
			<rect width={ size } height={ size } fill="#ffffff" />
			<path d={ path } fill="#000000" />
		</svg>
	);
}

const copy = ( text, notify, message ) => {
	if ( ! window.navigator.clipboard ) {
		notify( __( 'Copying is not available in this browser. Select the text and copy it yourself.', 'pressbastion' ) );
		return;
	}
	window.navigator.clipboard
		.writeText( text )
		.then( () => notify( message ) )
		.catch( () => notify( __( 'Could not copy. Select the text and copy it yourself.', 'pressbastion' ) ) );
};

function RecoveryCodes( { codes, username, notify, onDone } ) {
	const [ saved, setSaved ] = useState( false );
	const text = codes.join( '\n' );

	const download = () => {
		const body = [
			sprintf(
				/* translators: 1: site address, 2: username */
				__( 'PressBastion recovery codes for %1$s (%2$s)', 'pressbastion' ),
				window.location.host,
				username
			),
			__( 'Each code works once.', 'pressbastion' ),
			'',
			text,
			'',
		].join( '\n' );
		const url = URL.createObjectURL( new Blob( [ body ], { type: 'text/plain' } ) );
		const a = document.createElement( 'a' );
		a.href = url;
		a.download = 'pressbastion-recovery-codes.txt';
		document.body.appendChild( a );
		a.click();
		a.remove();
		URL.revokeObjectURL( url );
	};

	return (
		<div className="pb-stack pb-stack--wide">
			<Notice status="warning" isDismissible={ false }>
				{ __( 'Save these recovery codes now. They are not shown again. Each one signs you in once if you lose your phone.', 'pressbastion' ) }
			</Notice>
			<ul className="pb-codes">
				{ codes.map( ( code ) => (
					<li key={ code }>{ code }</li>
				) ) }
			</ul>
			<div className="pb-btnrow">
				<Button variant="secondary" onClick={ () => copy( text, notify, __( 'Recovery codes copied.', 'pressbastion' ) ) }>
					{ __( 'Copy', 'pressbastion' ) }
				</Button>
				<Button variant="secondary" onClick={ download }>
					{ __( 'Download', 'pressbastion' ) }
				</Button>
			</div>
			<CheckboxControl
				__nextHasNoMarginBottom
				label={ __( 'I have saved these codes somewhere safe', 'pressbastion' ) }
				checked={ saved }
				onChange={ setSaved }
			/>
			<div>
				<Button variant="primary" disabled={ ! saved } onClick={ onDone }>
					{ __( 'Done', 'pressbastion' ) }
				</Button>
			</div>
		</div>
	);
}

/**
 * Two-factor login for the signed-in person's own account.
 *
 * @param {Object}   props
 * @param {Function} props.notify   Shows a short message.
 * @param {Function} props.onChange Called after two-factor is switched on or off.
 */
export default function MyTwoFactor( { notify, onChange = () => {} } ) {
	const { data, error, loading, setData } = useResource( '/2fa/me' );
	const [ setup, setSetup ] = useState( null );
	const [ codes, setCodes ] = useState( null );
	const [ asking, setAsking ] = useState( '' );
	const [ code, setCode ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const [ problem, setProblem ] = useState( '' );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const run = ( promise, then ) => {
		setBusy( true );
		setProblem( '' );
		return promise
			.then( then )
			.catch( ( e ) => setProblem( errorText( e ) ) )
			.finally( () => setBusy( false ) );
	};

	const reset = () => {
		setAsking( '' );
		setCode( '' );
		setProblem( '' );
	};

	if ( data.overridden ) {
		return (
			<Notice status="warning" isDismissible={ false }>
				{ __( 'Two-factor login is switched off by PRESSBASTION_DISABLE_TWO_FACTOR in wp-config.php. Remove that line to turn it back on.', 'pressbastion' ) }
			</Notice>
		);
	}

	// Recovery codes, shown once after set-up or after asking for new ones.
	if ( codes ) {
		return <RecoveryCodes codes={ codes } username={ data.username } notify={ notify } onDone={ () => setCodes( null ) } />;
	}

	// Set-up in progress.
	if ( setup ) {
		const confirm = ( event ) => {
			event.preventDefault();
			run( post( '/2fa/me/confirm', { code } ), ( saved ) => {
				const { recovery_codes: fresh, ...status } = saved;
				setData( status );
				setCodes( fresh );
				setSetup( null );
				setCode( '' );
				onChange();
				notify( __( 'Two-factor login is on.', 'pressbastion' ) );
			} );
		};
		const spaced = setup.secret.replace( /(.{4})/g, '$1 ' ).trim();

		return (
			<form className="pb-setup" onSubmit={ confirm }>
				<ol className="pb-steps">
					<li>
						<p className="pb-strong">{ __( 'Scan this code with your authenticator app', 'pressbastion' ) }</p>
						<p className="pb-muted">
							{ __( 'Any app that makes 6-digit codes works: Google Authenticator, Microsoft Authenticator, Authy, 1Password and others.', 'pressbastion' ) }
						</p>
						<QrCode value={ setup.uri } />
						<p className="pb-muted">{ __( 'Cannot scan? Type this key into the app instead:', 'pressbastion' ) }</p>
						<div className="pb-key">
							<code className="pb-mono">{ spaced }</code>
							<Button variant="tertiary" size="small" onClick={ () => copy( setup.secret, notify, __( 'Key copied.', 'pressbastion' ) ) }>
								{ __( 'Copy', 'pressbastion' ) }
							</Button>
						</div>
					</li>
					<li>
						<p className="pb-strong">{ __( 'Type the 6-digit code the app shows', 'pressbastion' ) }</p>
						<div className="pb-codefield">
							<TextControl
								__nextHasNoMarginBottom
								__next40pxDefaultSize
								label={ __( 'Code', 'pressbastion' ) }
								value={ code }
								onChange={ setCode }
								inputMode="numeric"
								autoComplete="one-time-code"
								maxLength={ 7 }
							/>
						</div>
					</li>
				</ol>
				{ problem && (
					<Notice status="error" isDismissible={ false }>
						{ problem }
					</Notice>
				) }
				<div className="pb-btnrow">
					<Button variant="primary" type="submit" isBusy={ busy } disabled={ busy || code.replace( /\D/g, '' ).length !== 6 }>
						{ __( 'Turn on two-factor login', 'pressbastion' ) }
					</Button>
					<Button
						variant="tertiary"
						disabled={ busy }
						onClick={ () => {
							setSetup( null );
							reset();
						} }
					>
						{ __( 'Cancel', 'pressbastion' ) }
					</Button>
				</div>
			</form>
		);
	}

	// Off.
	if ( ! data.enabled ) {
		return (
			<div className="pb-stack pb-stack--wide">
				{ data.required && (
					<Notice status="warning" isDismissible={ false }>
						{ __( 'Your role on this site must use two-factor login. Set it up to carry on.', 'pressbastion' ) }
					</Notice>
				) }
				<p>
					<Badge>{ __( 'Off', 'pressbastion' ) }</Badge>{ ' ' }
					{ __( 'Your account is protected by your password alone.', 'pressbastion' ) }
				</p>
				<p className="pb-muted">
					{ __( 'With two-factor login, signing in also needs a 6-digit code from an app on your phone. A stolen or guessed password is then not enough.', 'pressbastion' ) }
				</p>
				{ problem && (
					<Notice status="error" isDismissible={ false }>
						{ problem }
					</Notice>
				) }
				<div>
					<Button variant="primary" isBusy={ busy } disabled={ busy } onClick={ () => run( post( '/2fa/me/start' ), setSetup ) }>
						{ __( 'Set up two-factor login', 'pressbastion' ) }
					</Button>
				</div>
			</div>
		);
	}

	// On.
	const submit = ( event ) => {
		event.preventDefault();
		if ( asking === 'disable' ) {
			run( post( '/2fa/me/disable', { code } ), ( status ) => {
				setData( status );
				reset();
				onChange();
				notify( __( 'Two-factor login is off.', 'pressbastion' ) );
			} );
		} else {
			run( post( '/2fa/me/recovery', { code } ), ( saved ) => {
				const { recovery_codes: fresh, ...status } = saved;
				setData( status );
				setCodes( fresh );
				reset();
			} );
		}
	};

	return (
		<div className="pb-stack pb-stack--wide">
			{ ! data.readable && (
				<Notice status="warning" isDismissible={ false }>
					{ __( 'App codes cannot be checked for your account because the security keys in wp-config.php have changed. Turn two-factor off with a recovery code, then set it up again.', 'pressbastion' ) }
				</Notice>
			) }
			<p>
				<Badge tone="accent">{ __( 'On', 'pressbastion' ) }</Badge>{ ' ' }
				{ data.enabled_at
					? sprintf(
							/* translators: %s: date and time */
							__( 'Signing in to your account needs a code. Switched on %s.', 'pressbastion' ),
							formatTime( data.enabled_at )
					  )
					: __( 'Signing in to your account needs a code.', 'pressbastion' ) }
			</p>
			<p className={ data.recovery_left <= 3 ? 'pb-strong' : 'pb-muted' }>
				{ sprintf(
					/* translators: %d: number of recovery codes */
					__( 'Recovery codes left: %d.', 'pressbastion' ),
					data.recovery_left
				) }{ ' ' }
				{ data.recovery_left <= 3 && __( 'Make a new set so you are not caught out.', 'pressbastion' ) }
			</p>

			{ asking ? (
				<form className="pb-confirm" onSubmit={ submit }>
					<p className="pb-strong">
						{ asking === 'disable'
							? __( 'Turn off two-factor login', 'pressbastion' )
							: __( 'Make new recovery codes', 'pressbastion' ) }
					</p>
					<p className="pb-muted">
						{ asking === 'disable'
							? __( 'Enter a code to confirm it is you.', 'pressbastion' )
							: __( 'Your old recovery codes stop working. Enter a code to confirm it is you.', 'pressbastion' ) }
					</p>
					<div className="pb-codefield">
						<TextControl
							__nextHasNoMarginBottom
							__next40pxDefaultSize
							label={ __( 'Code from your app, or a recovery code', 'pressbastion' ) }
							value={ code }
							onChange={ setCode }
							autoComplete="one-time-code"
							maxLength={ 24 }
						/>
					</div>
					{ problem && (
						<Notice status="error" isDismissible={ false }>
							{ problem }
						</Notice>
					) }
					<div className="pb-btnrow">
						<Button
							variant="primary"
							type="submit"
							isDestructive={ asking === 'disable' }
							isBusy={ busy }
							disabled={ busy || code.trim().length < 6 }
						>
							{ asking === 'disable' ? __( 'Turn off', 'pressbastion' ) : __( 'Make new codes', 'pressbastion' ) }
						</Button>
						<Button variant="tertiary" disabled={ busy } onClick={ reset }>
							{ __( 'Cancel', 'pressbastion' ) }
						</Button>
					</div>
				</form>
			) : (
				<div className="pb-btnrow">
					<Button variant="secondary" onClick={ () => setAsking( 'recovery' ) }>
						{ __( 'New recovery codes', 'pressbastion' ) }
					</Button>
					<Button variant="secondary" isDestructive onClick={ () => setAsking( 'disable' ) }>
						{ __( 'Turn off', 'pressbastion' ) }
					</Button>
				</div>
			) }
		</div>
	);
}
