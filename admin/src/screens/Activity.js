import { useState } from '@wordpress/element';
import { Button } from '@wordpress/components';
import { __, sprintf } from '@wordpress/i18n';

import { useResource } from '../api';
import { Badge, Card, Failure, Loading, PageHead, ProHint, eventLabel, formatTime, severityTone } from '../ui';

const PER_PAGE = 20;

export default function Activity() {
	const [ page, setPage ] = useState( 1 );
	const { data, error, loading } = useResource( `/log?page=${ page }&per_page=${ PER_PAGE }` );

	if ( loading && ! data ) {
		return <Loading />;
	}
	if ( error ) {
		return <Failure message={ error } />;
	}

	const pages = Math.max( 1, Math.ceil( data.total / PER_PAGE ) );

	return (
		<>
			<PageHead
				title={ __( 'Activity log', 'pressbastion' ) }
				intro={ __( 'Sign-ins, lockouts, plugin changes and user changes. Entries are removed automatically after 30 days.', 'pressbastion' ) }
			/>
			<ProHint>{ __( 'Someone who breaks in can wipe this log. Pro keeps a copy off your site for 90 days.', 'pressbastion' ) }</ProHint>
			<Card className="pb-card--flush">
				{ data.items.length === 0 ? (
					<p className="pb-muted pb-pad">{ __( 'Nothing recorded yet.', 'pressbastion' ) }</p>
				) : (
					<div className="pb-tablewrap">
						<table className="pb-table">
							<thead>
								<tr>
									<th scope="col">{ __( 'When', 'pressbastion' ) }</th>
									<th scope="col">{ __( 'Event', 'pressbastion' ) }</th>
									<th scope="col">{ __( 'Details', 'pressbastion' ) }</th>
									<th scope="col">{ __( 'User', 'pressbastion' ) }</th>
									<th scope="col">{ __( 'Address', 'pressbastion' ) }</th>
								</tr>
							</thead>
							<tbody>
								{ data.items.map( ( row ) => (
									<tr key={ row.id }>
										<td className="pb-nowrap">
											<time dateTime={ row.time }>{ formatTime( row.time ) }</time>
										</td>
										<td>
											<Badge tone={ severityTone( row.severity ) }>{ eventLabel( row.event ) }</Badge>
										</td>
										<td>{ row.message }</td>
										<td>{ row.user || '—' }</td>
										<td className="pb-mono">{ row.ip || '—' }</td>
									</tr>
								) ) }
							</tbody>
						</table>
					</div>
				) }
				{ pages > 1 && (
					<div className="pb-pager">
						<Button variant="secondary" disabled={ page <= 1 || loading } onClick={ () => setPage( page - 1 ) }>
							{ __( 'Newer', 'pressbastion' ) }
						</Button>
						<span className="pb-muted">
							{ sprintf(
								/* translators: 1: current page, 2: total pages */
								__( 'Page %1$d of %2$d', 'pressbastion' ),
								page,
								pages
							) }
						</span>
						<Button variant="secondary" disabled={ page >= pages || loading } onClick={ () => setPage( page + 1 ) }>
							{ __( 'Older', 'pressbastion' ) }
						</Button>
					</div>
				) }
			</Card>
		</>
	);
}
