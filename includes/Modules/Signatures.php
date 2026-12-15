<?php
/**
 * Built-in malware signatures for the file scanner.
 *
 * These are patterns for recognising malicious code in other files. This file
 * contains no executable malware.
 *
 * @package PressBastion
 */

namespace PressBastion\Modules;

defined( 'ABSPATH' ) || exit;

class Signatures {

	/**
	 * @return array<int, array{id: string, title: string, severity: string, pattern: string}>
	 */
	public static function builtin() {
		$req = '\$_(?:POST|GET|REQUEST|COOKIE|SERVER|FILES)\b';
		return array(
			array(
				'id'       => 'eval-decoded',
				'title'    => __( 'Runs hidden (encoded) code', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~\b(?:eval|assert)\s*\(\s*@?\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|rawurldecode|hex2bin|convert_uudecode)\s*\(~i',
			),
			array(
				'id'       => 'exec-request',
				'title'    => __( 'Runs commands or code sent by a visitor', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~\b(?:eval|assert|system|passthru|shell_exec|exec|popen|proc_open|create_function)\s*\(\s*@?\s*(?:(?:stripslashes|base64_decode|trim|urldecode)\s*\(\s*)*' . $req . '~i',
			),
			array(
				'id'       => 'request-as-function',
				'title'    => __( 'Calls a function named by a visitor', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~\$_(?:POST|GET|REQUEST|COOKIE)\s*\[\s*[\'"]?\w+[\'"]?\s*\]\s*\(\s*(?:@?\s*\$_(?:POST|GET|REQUEST|COOKIE)|[\'"])~i',
			),
			array(
				'id'       => 'known-shell',
				'title'    => __( 'Known web shell', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~\b(?:c99shell|r57shell|b374k|FilesMan|IndoXploit|AnonymousFox|wso_version|WSOsetcookie|Alfa[_ ]Team|alfacgiapi|p0wny@shell|weevely)\b~',
			),
			array(
				'id'       => 'hidden-eval',
				'title'    => __( 'Disguised call to run code', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~strrev\s*\(\s*[\'"](?:edoced_46esab|lave|tressa|etalfnizg)[\'"]|\\\\x65\\\\x76\\\\x61\\\\x6c|chr\s*\(\s*101\s*\)\s*\.\s*chr\s*\(\s*118\s*\)\s*\.\s*chr\s*\(\s*97\s*\)\s*\.\s*chr\s*\(\s*108\s*\)|[\'"]ev[\'"]\s*\.\s*[\'"]al[\'"]|[\'"]base[\'"]\s*\.\s*[\'"]64_de[\'"]\s*\.\s*[\'"]code[\'"]|[\'"]b[\'"]\s*\.\s*[\'"]as[\'"]\s*\.\s*[\'"]e6~i',
			),
			array(
				'id'       => 'hex-include',
				'title'    => __( 'Loads a file whose name is disguised', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~@?\s*(?:include|require)(?:_once)?\s*\(?\s*["\'](?:[^"\'\n]{0,40})(?:\\\\x[0-9a-f]{2}|\\\\[0-7]{2,3}){4,}~i',
			),
			array(
				'id'       => 'ico-include',
				'title'    => __( 'Loads code from an image or icon file', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~@\s*(?:include|require)(?:_once)?\s*\(?\s*["\'][^"\'\n]{1,200}\.(?:ico|png|jpe?g|gif)["\']~i',
			),
			array(
				'id'       => 'uploader',
				'title'    => __( 'Lets a visitor upload files to any location', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~(?:move_uploaded_file|copy)\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*[\'"]tmp_name[\'"]\s*\]\s*,\s*(?:\$_(?:POST|GET|REQUEST|COOKIE)|\$_FILES\s*\[[^\]]+\]\s*\[\s*[\'"]name[\'"]\s*\]\s*\))~i',
			),
			array(
				'id'       => 'auth-bypass',
				'title'    => __( 'Signs a visitor in as any user', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~wp_set_auth_cookie\s*\(\s*(?:\(\s*int\s*\)\s*|intval\s*\(\s*|absint\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b~i',
			),
			array(
				'id'       => 'write-request',
				'title'    => __( 'Writes a file with contents sent by a visitor', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~\b(?:file_put_contents|fwrite|fputs)\s*\(\s*[^,;]{1,120},\s*(?:(?:base64_decode|stripslashes|gzinflate|urldecode)\s*\(\s*)+\$_(?:POST|GET|REQUEST|COOKIE)\b~i',
			),
			array(
				'id'       => 'packed-payload',
				'title'    => __( 'Unpacks a hidden block of code', 'pressbastion' ),
				'severity' => 'medium',
				'pattern'  => '~\b(?:gzinflate|gzuncompress|str_rot13)\s*\(\s*(?:base64_decode|str_rot13|strrev)\s*\(\s*[\'"][A-Za-z0-9+/=]{200,}~i',
			),
			array(
				'id'       => 'htaccess-handler',
				'title'    => __( 'Makes the server run images or text files as code', 'pressbastion' ),
				'severity' => 'high',
				'pattern'  => '~^\s*(?:AddHandler|AddType|SetHandler)\s+[^\n#]*(?:php|x-httpd)[^\n#]*\.(?:jpe?g|png|gif|ico|txt|css|js)\b~im',
			),
			array(
				'id'       => 'htaccess-cloak',
				'title'    => __( 'Sends search-engine visitors to another site', 'pressbastion' ),
				'severity' => 'medium',
				'pattern'  => '~RewriteCond\s+%\{HTTP_(?:REFERER|USER_AGENT)\}\s+[^\n]*(?:google|bing|yahoo|yandex)[^\n]*\n(?:\s*RewriteCond[^\n]*\n){0,6}\s*RewriteRule\s+\S+\s+https?://~i',
			),
		);
	}
}
