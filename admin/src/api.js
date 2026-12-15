import apiFetch from '@wordpress/api-fetch';
import { useCallback, useEffect, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';

const base = '/pressbastion/v1';

export const get = ( path ) => apiFetch( { path: base + path } );
export const post = ( path, data = {} ) => apiFetch( { path: base + path, method: 'POST', data } );
export const del = ( path, data = {} ) => apiFetch( { path: base + path, method: 'DELETE', data } );

export const errorText = ( error ) =>
	error?.message || __( 'Something went wrong. Reload the page and try again.', 'pressbastion' );

/**
 * Load one endpoint. Returns { data, setData, error, loading, reload }.
 */
export function useResource( path ) {
	const [ state, setState ] = useState( { data: null, error: null, loading: true } );

	const reload = useCallback( () => {
		setState( ( s ) => ( { ...s, loading: true, error: null } ) );
		return get( path )
			.then( ( data ) => setState( { data, error: null, loading: false } ) )
			.catch( ( error ) => setState( { data: null, error: errorText( error ), loading: false } ) );
	}, [ path ] );

	useEffect( () => {
		reload();
	}, [ reload ] );

	const setData = useCallback( ( data ) => setState( { data, error: null, loading: false } ), [] );

	return { ...state, setData, reload };
}
