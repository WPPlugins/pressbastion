import { useState } from '@wordpress/element';
import { Button, ToggleControl } from '@wordpress/components';
import { __ } from '@wordpress/i18n';

import { post, errorText, useResource } from '../api';
import { Badge, Card, Failure, Loading, PageHead } from '../ui';

export default function Hardening( { notify } ) {
	const { data, error, loading, setData } = useResource( '/hardening' );
	const [ busy, setBusy ] = useState( false );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const toggle = ( item, enabled ) => {
		const previous = data;
		// Show the change at once; roll back if the server refuses it.
		setData( data.map( ( i ) => ( i.id === item.id ? { ...i, enabled } : i ) ) );
		post( '/hardening', { id: item.id, enabled } )
			.then( setData )
			.catch( ( e ) => {
				setData( previous );
				notify( errorText( e ) );
			} );
	};

	const applyAll = () => {
		setBusy( true );
		post( '/hardening/recommended' )
			.then( ( items ) => {
				setData( items );
				notify( __( 'Recommended protections switched on.', 'pressbastion' ) );
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( false ) );
	};

	const pending = data.some( ( i ) => i.recommended && ! i.enabled );

	return (
		<>
			<PageHead
				title={ __( 'Hardening', 'pressbastion' ) }
				intro={ __( 'Close the doors attackers try first. Each switch takes effect at once and reverses when you turn it off. Nothing is written to wp-config.php or .htaccess.', 'pressbastion' ) }
				action={
					pending && (
						<Button variant="primary" isBusy={ busy } disabled={ busy } onClick={ applyAll }>
							{ __( 'Switch on all recommended', 'pressbastion' ) }
						</Button>
					)
				}
			/>
			<Card className="pb-card--flush">
				<ul className="pb-rows">
					{ data.map( ( item ) => (
						<li key={ item.id } className="pb-row">
							<div className="pb-row__text">
								<p className="pb-row__title">
									{ item.title }
									{ item.recommended && <Badge tone="accent">{ __( 'Recommended', 'pressbastion' ) }</Badge> }
									{ item.forced && <Badge>{ __( 'Set in wp-config.php', 'pressbastion' ) }</Badge> }
								</p>
								<p className="pb-muted">{ item.description }</p>
							</div>
							<ToggleControl
								__nextHasNoMarginBottom
								label={ <span className="screen-reader-text">{ item.title }</span> }
								checked={ item.enabled }
								disabled={ item.forced }
								onChange={ ( value ) => toggle( item, value ) }
							/>
						</li>
					) ) }
				</ul>
			</Card>
		</>
	);
}
