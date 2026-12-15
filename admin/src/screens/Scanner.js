import { useEffect, useRef, useState } from '@wordpress/element';
import { Button, Notice, SelectControl } from '@wordpress/components';
import { __, _n, sprintf } from '@wordpress/i18n';

import { post, errorText, useResource } from '../api';
import { Badge, Card, Failure, Loading, PageHead, ProHint, formatTime } from '../ui';
import Vulnerabilities from '../Vulnerabilities';

const kindText = ( finding ) => {
	if ( finding.kind === 'core_modified' ) {
		return [ __( 'WordPress file changed', 'pressbastion' ), __( 'This file is part of WordPress but does not match the official copy. Reinstall WordPress from Dashboard > Updates to replace it.', 'pressbastion' ) ];
	}
	if ( finding.kind === 'plugin_modified' ) {
		return [
			sprintf( /* translators: %s: plugin name */ __( 'Plugin file changed: %s', 'pressbastion' ), finding.title ),
			__( 'This file does not match the copy published on WordPress.org for this version of the plugin. Reinstall the plugin to replace it. If you or your host changed the file on purpose, ignore it.', 'pressbastion' ),
		];
	}
	if ( finding.kind === 'core_unknown' ) {
		return [ __( 'Does not belong to WordPress', 'pressbastion' ), __( 'This file sits in a WordPress folder but is not part of WordPress. Unless you put it there, delete it.', 'pressbastion' ) ];
	}
	if ( finding.kind === 'php_in_uploads' ) {
		return [ __( 'Code in the uploads folder', 'pressbastion' ), __( 'The uploads folder is for images and documents. A PHP file here is usually planted by an attacker.', 'pressbastion' ) ];
	}
	return [
		finding.title,
		finding.can_delete
			? __( 'This file contains code that matches known malware.', 'pressbastion' )
			: __( 'This file contains code that matches known malware. Replace the plugin or theme it belongs to with a clean copy. Security plugins can match because they contain the same patterns: if you trust it, ignore it.', 'pressbastion' ),
	];
};

const phaseText = {
	list: __( 'Listing files…', 'pressbastion' ),
	core: __( 'Comparing WordPress files with the official copies…', 'pressbastion' ),
	plugins: __( 'Comparing plugins with the copies on WordPress.org…', 'pressbastion' ),
	files: __( 'Searching plugins, themes and uploads for malicious code…', 'pressbastion' ),
};

export default function Scanner( { notify } ) {
	const { data, error, loading, setData } = useResource( '/scan' );
	const [ busy, setBusy ] = useState( '' );
	const [ showIgnored, setShowIgnored ] = useState( false );
	const alive = useRef( true );

	useEffect( () => () => ( alive.current = false ), [] );

	// While a scan runs, keep asking the site to do the next slice of work.
	const running = data && data.status === 'running';
	useEffect( () => {
		if ( ! running ) {
			return undefined;
		}
		const timer = setTimeout( () => {
			post( '/scan', { action: 'step' } )
				.then( ( fresh ) => alive.current && setData( fresh ) )
				.catch( ( e ) => alive.current && notify( errorText( e ) ) );
		}, 400 );
		return () => clearTimeout( timer );
	}, [ running, data ] );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const send = ( body, message, key = 'main' ) => {
		setBusy( key );
		post( '/scan', body )
			.then( ( fresh ) => {
				setData( fresh );
				if ( message ) {
					notify( message );
				}
			} )
			.catch( ( e ) => notify( errorText( e ) ) )
			.finally( () => setBusy( '' ) );
	};

	const remove = ( finding ) => {
		// eslint-disable-next-line no-alert
		if ( window.confirm( sprintf( /* translators: %s: file name */ __( 'Delete %s from the site? This cannot be undone.', 'pressbastion' ), finding.file ) ) ) {
			send( { action: 'delete', id: finding.id }, __( 'File deleted.', 'pressbastion' ), finding.id );
		}
	};

	const open = data.findings.filter( ( f ) => ! f.ignored );
	const ignored = data.findings.filter( ( f ) => f.ignored );
	const shown = showIgnored ? ignored : open;

	return (
		<>
			<PageHead
				title={ __( 'Malware scanner', 'pressbastion' ) }
				intro={ __( 'Warns about plugins with known security holes, compares WordPress and your plugins with the official files, looks for code where there should be none, and searches plugins, themes and uploads for known malware. It reports; it never changes a file unless you tell it to.', 'pressbastion' ) }
			/>

			<Card title={ __( 'Known vulnerabilities', 'pressbastion' ) }>
				<Vulnerabilities notify={ notify } />
			</Card>

			<Card title={ __( 'Scan', 'pressbastion' ) }>
				<div className="pb-licence">
					{ running ? (
						<>
							<p>
								<Badge tone="accent">{ __( 'Scanning', 'pressbastion' ) }</Badge> { phaseText[ data.phase ] || '' }
							</p>
							<div className="pb-progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow={ data.progress } aria-label={ __( 'Scan progress', 'pressbastion' ) }>
								<span style={ { width: data.progress + '%' } } />
							</div>
							<div className="pb-btnrow">
								<Button variant="tertiary" onClick={ () => send( { action: 'cancel' }, __( 'Scan stopped.', 'pressbastion' ) ) }>
									{ __( 'Stop', 'pressbastion' ) }
								</Button>
								<span className="pb-muted">
									{ sprintf(
										/* translators: %d: number of files */
										__( '%d files checked. You can leave this page; the scan carries on in the background.', 'pressbastion' ),
										data.checked
									) }
								</span>
							</div>
						</>
					) : (
						<>
							<p>
								{ data.status === 'done' && open.length === 0 && <Badge tone="accent">{ __( 'Clean', 'pressbastion' ) }</Badge> }
								{ data.status === 'done' && open.length > 0 && <Badge tone="warn">{ __( 'Needs a look', 'pressbastion' ) }</Badge> }
								{ data.status === 'idle' && <Badge>{ __( 'Not scanned yet', 'pressbastion' ) }</Badge> }{ ' ' }
								{ data.status === 'done' &&
									sprintf(
										/* translators: 1: number of files checked, 2: date and time */
										__( '%1$d files checked on %2$s.', 'pressbastion' ),
										data.checked,
										formatTime( data.finished_at )
									) }{ ' ' }
								{ data.status === 'done' && open.length === 0 && __( 'Nothing found.', 'pressbastion' ) }
								{ data.status === 'done' &&
									open.length > 0 &&
									sprintf(
										/* translators: %d: number of files */
										_n( '%d file needs a look.', '%d files need a look.', open.length, 'pressbastion' ),
										open.length
									) }
							</p>
							{ data.notes.includes( 'no_checksums' ) && (
								<Notice status="warning" isDismissible={ false }>
									{ __( 'The official WordPress file list could not be downloaded from WordPress.org, so WordPress’s own files were searched for malware but not compared with the originals. Try again later.', 'pressbastion' ) }
								</Notice>
							) }
							{ data.notes.includes( 'no_plugin_checksums' ) && (
								<Notice status="warning" isDismissible={ false }>
									{ __( 'WordPress.org could not be reached to compare some plugins with their published copies. They were still searched for malware.', 'pressbastion' ) }
								</Notice>
							) }
							{ data.notes.includes( 'too_many' ) && (
								<Notice status="warning" isDismissible={ false }>
									{ __( 'This site has more files than one scan covers, so some were not checked.', 'pressbastion' ) }
								</Notice>
							) }
							<div className="pb-btnrow">
								<Button variant="primary" isBusy={ busy === 'main' } disabled={ busy !== '' } onClick={ () => send( { action: 'start' } ) }>
									{ data.status === 'done' ? __( 'Scan again', 'pressbastion' ) : __( 'Scan now', 'pressbastion' ) }
								</Button>
								<span className="pb-muted">
									{ sprintf(
										/* translators: %d: number of signatures */
										__( '%d malware signatures loaded.', 'pressbastion' ),
										data.signatures
									) }
								</span>
							</div>
						</>
					) }
				</div>
			</Card>

			{ ! running && <ProHint>{ __( 'Pro gets new malware signatures the day they are released. Free sites that switch on rule updates get them 30 days later.', 'pressbastion' ) }</ProHint> }

			{ ! running && data.findings.length > 0 && (
				<Card
					title={ showIgnored ? __( 'Ignored', 'pressbastion' ) : __( 'Results', 'pressbastion' ) }
					action={
						ignored.length > 0 && (
							<Button variant="link" onClick={ () => setShowIgnored( ! showIgnored ) }>
								{ showIgnored
									? __( 'Back to results', 'pressbastion' )
									: sprintf(
											/* translators: %d: number of files */
											__( 'Ignored (%d)', 'pressbastion' ),
											ignored.length
									  ) }
							</Button>
						)
					}
				>
					{ shown.length === 0 ? (
						<p className="pb-muted">{ __( 'Nothing left to look at.', 'pressbastion' ) }</p>
					) : (
						<ul className="pb-findings">
							{ shown.map( ( finding ) => {
								const [ title, help ] = kindText( finding );
								return (
									<li key={ finding.id }>
										<div>
											<p className="pb-strong">
												<Badge tone={ finding.severity === 'high' ? 'warn' : 'neutral' }>{ finding.severity === 'high' ? __( 'Serious', 'pressbastion' ) : __( 'Suspicious', 'pressbastion' ) }</Badge> { title }
											</p>
											<p className="pb-findings__file">
												{ finding.file }
												{ finding.line > 0 && sprintf( /* translators: %d: line number */ __( ', line %d', 'pressbastion' ), finding.line ) }
											</p>
											<p className="pb-muted">
												{ help }{ ' ' }
												{ finding.modified && sprintf( /* translators: %s: date and time */ __( 'Last changed %s.', 'pressbastion' ), formatTime( finding.modified ) ) }
											</p>
										</div>
										<div className="pb-findings__actions">
											{ finding.ignored ? (
												<Button variant="secondary" disabled={ busy !== '' } onClick={ () => send( { action: 'unignore', id: finding.id }, '', finding.id ) }>
													{ __( 'Stop ignoring', 'pressbastion' ) }
												</Button>
											) : (
												<Button variant="secondary" disabled={ busy !== '' } onClick={ () => send( { action: 'ignore', id: finding.id }, __( 'Ignored until the file changes.', 'pressbastion' ), finding.id ) }>
													{ __( 'Ignore', 'pressbastion' ) }
												</Button>
											) }
											{ finding.can_delete && (
												<Button variant="secondary" isDestructive isBusy={ busy === finding.id } disabled={ busy !== '' } onClick={ () => remove( finding ) }>
													{ __( 'Delete file', 'pressbastion' ) }
												</Button>
											) }
										</div>
									</li>
								);
							} ) }
						</ul>
					) }
				</Card>
			) }

			<Card title={ __( 'Automatic scans', 'pressbastion' ) }>
				<div className="pb-licence">
					<SelectControl
						__nextHasNoMarginBottom
						__next40pxDefaultSize
						label={ __( 'Scan this site', 'pressbastion' ) }
						value={ data.schedule }
						options={ [
							{ value: 'weekly', label: __( 'Every week', 'pressbastion' ) },
							{ value: 'daily', label: __( 'Every day', 'pressbastion' ) },
							{ value: 'off', label: __( 'Only when I press the button', 'pressbastion' ) },
						] }
						onChange={ ( schedule ) => send( { schedule }, __( 'Saved.', 'pressbastion' ), 'schedule' ) }
						help={
							data.schedule === 'off'
								? __( 'No automatic scans. A scan asks WordPress.org for the official file lists of your WordPress version and plugins, so scans only run by themselves once you choose a schedule here.', 'pressbastion' )
								: sprintf(
										/* translators: %s: date and time */
										__( 'Next scan around %s. If it finds something you get an email, unless you switched that alert off in Settings.', 'pressbastion' ),
										data.next_at ? formatTime( data.next_at ) : '—'
								  )
						}
					/>
				</div>
			</Card>
		</>
	);
}
