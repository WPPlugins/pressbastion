import { useCallback, useState } from '@wordpress/element';
import { Snackbar } from '@wordpress/components';
import { __ } from '@wordpress/i18n';

import { Card, PageHead } from './ui';
import MyTwoFactor from './MyTwoFactor';

/**
 * Users > Two-factor login: the one screen every signed-in person can open,
 * for their own account.
 */
export default function Account() {
	const [ toast, setToast ] = useState( null );
	const notify = useCallback( ( message ) => setToast( { message, key: Date.now() } ), [] );

	return (
		<div className="pb-app pb-app--plain">
			<main className="pb-main">
				<PageHead
					title={ __( 'Two-factor login', 'pressbastion' ) }
					intro={ __( 'After your password, signing in asks for a 6-digit code from an app on your phone. A stolen password on its own no longer gets anyone in.', 'pressbastion' ) }
				/>
				<Card title={ __( 'Your account', 'pressbastion' ) }>
					<MyTwoFactor notify={ notify } />
				</Card>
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
