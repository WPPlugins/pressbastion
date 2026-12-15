import { useState } from '@wordpress/element';
import { Button, Notice } from '@wordpress/components';
import { __, sprintf } from '@wordpress/i18n';

import { post, errorText, useResource } from './api';
import { Badge, Failure, Loading, formatTime } from './ui';

/* The tamper check: are PressBastion's own files the ones that were released? */
export default function PluginFiles( { notify } ) {
	const { data, error, loading, setData } = useResource( '/integrity' );
	const [ busy, setBusy ] = useState( false );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const check = () => {
		setBusy( true );
		post( '/integrity' )
			.then( ( fresh ) => {
				setData( fresh );
				notify( __( 'Files checked.', 'pressbastion' ) );
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( false ) );
	};

	const groups = [
		[ __( 'Changed', 'pressbastion' ), data.changed ],
		[ __( 'Missing', 'pressbastion' ), data.missing ],
		[ __( 'Added', 'pressbastion' ), data.added ],
	].filter( ( [ , files ] ) => files.length > 0 );

	return (
		<div className="pb-licence">
			<p>
				{ data.status === 'ok' && <Badge tone="accent">{ __( 'Original', 'pressbastion' ) }</Badge> }
				{ data.status === 'modified' && <Badge tone="warn">{ __( 'Modified', 'pressbastion' ) }</Badge> }{ ' ' }
				{ data.status === 'ok' && __( 'Every PressBastion file matches the signed release.', 'pressbastion' ) }
				{ data.status === 'modified' && __( 'Some PressBastion files do not match the signed release.', 'pressbastion' ) }
			</p>
			{ data.status === 'modified' && (
				<Notice status="warning" isDismissible={ false }>
					{ __( 'If you did not change these files yourself, treat it as a sign of a break-in: reinstall PressBastion from a fresh download, change your passwords, and look for other changed files on the site. Your protection keeps running in the meantime.', 'pressbastion' ) }
				</Notice>
			) }
			{ groups.map( ( [ label, files ] ) => (
				<div key={ label }>
					<p className="pb-strong">{ label }</p>
					<ul className="pb-filelist">
						{ files.map( ( file ) => (
							<li key={ file }>{ file }</li>
						) ) }
					</ul>
				</div>
			) ) }
			<div className="pb-btnrow">
				<Button variant="secondary" isBusy={ busy } disabled={ busy } onClick={ check }>
					{ __( 'Check now', 'pressbastion' ) }
				</Button>
				{ data.checked_at && (
					<span className="pb-muted">
						{ sprintf(
							/* translators: %s: date and time */
							__( 'Last checked %s. Checked again every day.', 'pressbastion' ),
							formatTime( data.checked_at )
						) }
					</span>
				) }
			</div>
		</div>
	);
}
