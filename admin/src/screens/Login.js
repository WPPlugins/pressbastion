import { useEffect, useState } from '@wordpress/element';
import { Button, Notice, TextControl, ToggleControl } from '@wordpress/components';
import { __ } from '@wordpress/i18n';

import { post, errorText, useResource } from '../api';
import { Card, Failure, Loading, PageHead } from '../ui';

const fields = [
	{
		key: 'max_attempts',
		label: __( 'Failed sign-ins before lockout', 'pressbastion' ),
		help: __( 'Between 3 and 20.', 'pressbastion' ),
		min: 3,
		max: 20,
	},
	{
		key: 'window_minutes',
		label: __( 'Counted within (minutes)', 'pressbastion' ),
		help: __( 'Failures older than this are forgotten.', 'pressbastion' ),
		min: 1,
		max: 1440,
	},
	{
		key: 'lockout_minutes',
		label: __( 'Lockout length (minutes)', 'pressbastion' ),
		help: __( 'How long the address stays blocked.', 'pressbastion' ),
		min: 1,
		max: 10080,
	},
];

export default function Login( { notify } ) {
	const { data, error, loading, setData } = useResource( '/login' );
	const [ form, setForm ] = useState( null );
	const [ busy, setBusy ] = useState( false );

	useEffect( () => {
		if ( data ) {
			setForm( data );
		}
	}, [ data ] );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}
	if ( ! form ) {
		return <Loading />;
	}

	const save = () => {
		setBusy( true );
		post( '/login', {
			enabled: form.enabled,
			max_attempts: Number( form.max_attempts ),
			window_minutes: Number( form.window_minutes ),
			lockout_minutes: Number( form.lockout_minutes ),
		} )
			.then( ( saved ) => {
				setData( saved );
				notify( __( 'Login protection saved.', 'pressbastion' ) );
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( false ) );
	};

	return (
		<>
			<PageHead
				title={ __( 'Login protection', 'pressbastion' ) }
				intro={ __( 'Blocks an address after repeated failed sign-ins, on the login page and over XML-RPC alike.', 'pressbastion' ) }
			/>

			{ form.overridden && (
				<Notice status="warning" isDismissible={ false }>
					{ __( 'Login protection is switched off by PRESSBASTION_DISABLE_LOGIN_PROTECTION in wp-config.php. Remove that line to turn it back on.', 'pressbastion' ) }
				</Notice>
			) }

			<Card>
				<ToggleControl
					__nextHasNoMarginBottom
					label={ __( 'Lock out repeated failed sign-ins', 'pressbastion' ) }
					checked={ !! form.enabled }
					onChange={ ( enabled ) => setForm( { ...form, enabled } ) }
				/>
				<div className="pb-fields">
					{ fields.map( ( f ) => (
						<TextControl
							key={ f.key }
							__nextHasNoMarginBottom
							__next40pxDefaultSize
							type="number"
							min={ f.min }
							max={ f.max }
							label={ f.label }
							help={ f.help }
							value={ form[ f.key ] }
							disabled={ ! form.enabled }
							onChange={ ( value ) => setForm( { ...form, [ f.key ]: value } ) }
						/>
					) ) }
				</div>
				<div className="pb-actions">
					<Button variant="primary" isBusy={ busy } disabled={ busy } onClick={ save }>
						{ __( 'Save changes', 'pressbastion' ) }
					</Button>
				</div>
			</Card>

			<Card title={ __( 'Locked yourself out?', 'pressbastion' ) }>
				<p className="pb-muted">
					{ __( 'Add this line to wp-config.php, sign in, then remove it:', 'pressbastion' ) }
				</p>
				<code className="pb-code">define( 'PRESSBASTION_DISABLE_LOGIN_PROTECTION', true );</code>
			</Card>
		</>
	);
}
