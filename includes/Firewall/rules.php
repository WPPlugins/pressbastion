<?php
/**
 * Core firewall rules.
 *
 * Rules are data, not code: each is a pattern and the parts of a request it
 * is tested against. The same shape will be used for rules delivered by the
 * PressBastion rule feed.
 *
 * Targets:
 *   args  values in the query string, form body and JSON body
 *   uri   the request path and query string
 *   ua    the User-Agent header
 *   files names of uploaded files
 *   path  the request path, without the query string
 *
 * Titles and descriptions live in Firewall::labels(), so that nothing here is
 * translated before WordPress is ready to load translations.
 *
 * Patterns are deliberately narrow. A rule that fires on ordinary writing
 * ("I need sleep (badly)") does more harm than the attack it stops.
 *
 * @package PressBastion
 */

defined( 'ABSPATH' ) || exit;

return array(
	array(
		'id'          => 'sqli-union',
		'category'    => 'sql',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/\bunion\b[\s\/*(+]+(?:all[\s\/*(+]+)?select\b/i',
	),
	array(
		'id'          => 'sqli-timing',
		'category'    => 'sql',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\s+[\'"]|\b(?:extractvalue|updatexml|load_file)\s*\(|\binto\s+(?:out|dump)file\b/i',
	),
	array(
		'id'          => 'sqli-schema',
		'category'    => 'sql',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/\binformation_schema\b|\bselect\b.{1,80}\bfrom\s+[`\'"]?\w+_users\b|\buser_pass\b/i',
	),
	array(
		'id'          => 'sqli-tautology',
		'category'    => 'sql',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/[\'"]\s*(?:or|and)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+|[\'"]\s*;\s*(?:drop|delete|update|insert)\s/i',
	),
	array(
		'id'          => 'xss-script',
		'category'    => 'xss',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/<\s*script\b|<\s*\/\s*script\s*>/i',
	),
	array(
		'id'          => 'xss-handler',
		'category'    => 'xss',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/<[^>]*\bon(?:error|load|click|mouseover|mouseenter|focus|toggle|start|animationstart)\s*=|<[^>]*(?:java|vb)script\s*:|<\s*(?:iframe|object|embed)\b[^>]*\bsrc\s*=/i',
	),
	array(
		'id'          => 'lfi-traversal',
		'category'    => 'files',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/(?:\.\.[\/\\\\]){2,}|\.\.[\/\\\\](?:etc|proc|windows|boot|wp-config)|\/etc\/(?:passwd|shadow)\b|\/proc\/self\/environ|^(?:[\w.\-\/\\\\:]*[\/\\\\])?(?:wp-config\.php|\.htpasswd|\.env)$/i',
	),
	array(
		'id'          => 'rfi-wrapper',
		'category'    => 'files',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/\b(?:php|expect|phar|zip|glob|ogg|rar|ssh2):\/\//i',
	),
	array(
		'id'          => 'rce-php',
		'category'    => 'code',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/<\?(?:php\b|=)|\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open|create_function)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER)|base64_decode|gzinflate|gzuncompress|str_rot13)/i',
	),
	array(
		'id'          => 'rce-command',
		'category'    => 'code',
		'targets'     => array( 'args', 'uri' ),
		'pattern'     => '/(?:;|\|\||&&|\||`|\$\()\s*(?:wget|curl)\s+(?:-\w+\s+)*https?:\/\/|(?:;|\|\||&&|\||`|\$\()\s*(?:cat|head|tail|less|more)\s+\/(?:etc|proc|var|home)\/|\b(?:bash|sh|nc|ncat)\s+-[cei]\s/i',
	),
	array(
		'id'          => 'upload-php',
		'category'    => 'files',
		'targets'     => array( 'files' ),
		'pattern'     => '/\.(?:php\d?|phtml|phar|pht|phps)(?:\.|$)/i',
	),
	array(
		'id'          => 'ua-scanner',
		'category'    => 'bots',
		'targets'     => array( 'ua' ),
		'pattern'     => '/\b(?:sqlmap|nikto|nessus|acunetix|wpscan|masscan|zgrab|nuclei|dirbuster|gobuster|havij|netsparker|openvas|w3af|fimap|commix)\b/i',
	),
	array(
		'id'          => 'probe-secrets',
		'category'    => 'bots',
		'targets'     => array( 'path' ),
		'pattern'     => '/\/\.(?:git|svn|hg)(?:\/|$)|\/\.env(?:\.[\w.-]+)?$|\/wp-config\.php[.~_\-\w]+$|\.sql(?:\.gz|\.zip|\.bz2)?$/i',
	),
);
