import domReady from '@wordpress/dom-ready';
import { createRoot } from '@wordpress/element';
import App from './App';
import Account from './Account';
import './admin.css';

domReady( () => {
	const app = document.getElementById( 'pressbastion-root' );
	if ( app ) {
		createRoot( app ).render( <App /> );
	}
	const account = document.getElementById( 'pressbastion-account-root' );
	if ( account ) {
		createRoot( account ).render( <Account /> );
	}
} );
