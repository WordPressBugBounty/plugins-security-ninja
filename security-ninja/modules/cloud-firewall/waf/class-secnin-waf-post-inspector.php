<?php
/**
 * Shared POST body, JSON payload, and file upload inspector (no WordPress APIs).
 *
 * Used by both Early Firewall (Secnin_Waf_Decision_Engine) and WordPress-level
 * Cloud Firewall (Wf_sn_cf) so both layers enforce the exact same narrow rules.
 *
 * @package Security_Ninja
 */

if ( ! defined( 'SECNIN_WAF_BOOTSTRAP' ) && ! defined( 'ABSPATH' ) && ! defined( 'SECNIN_FS_ATOMIC_STANDALONE' ) ) {
	exit;
}

/**
 * Class Secnin_Waf_Post_Inspector
 */
class Secnin_Waf_Post_Inspector {

	const MAX_VALUE_BYTES         = 65536;   // 64 KB per field value.
	const MAX_REQUEST_BYTES       = 262144;  // 256 KB total inspected bytes per request.
	const MAX_JSON_CONTENT_LENGTH = 1048576; // 1 MB max Content-Length before reading php://input.
	const UPLOAD_SNIFF_BYTES      = 4096;    // First 4 KB of uploaded files.
	const MAX_ARRAY_DEPTH         = 16;

	/**
	 * Valid inspection modes.
	 *
	 * @var array<int, string>
	 */
	const VALID_MODES = array( 'block', 'log', 'off' );

	/**
	 * Resolve effective POST inspection mode (block | log | off).
	 *
	 * Constant SECNIN_WAF_POST_INSPECTION_MODE takes precedence when valid.
	 *
	 * @param string $config_mode Mode from config or filter.
	 * @return string
	 */
	public static function resolve_mode( $config_mode = 'block' ) {
		if ( defined( 'SECNIN_WAF_POST_INSPECTION_MODE' ) && is_string( SECNIN_WAF_POST_INSPECTION_MODE ) ) {
			$const_mode = strtolower( trim( SECNIN_WAF_POST_INSPECTION_MODE ) );
			if ( in_array( $const_mode, self::VALID_MODES, true ) ) {
				return $const_mode;
			}
		}

		$mode = is_string( $config_mode ) ? strtolower( trim( $config_mode ) ) : '';
		if ( in_array( $mode, self::VALID_MODES, true ) ) {
			return $mode;
		}

		return 'block';
	}

	/**
	 * Whether cookies indicate a logged-in WordPress session.
	 *
	 * Early Firewall cannot check user capabilities, so it skips POST inspection
	 * when any wordpress_logged_in_* cookie is present; WordPress-level firewall
	 * then inspects logged-in users who lack edit_posts.
	 *
	 * @param array $cookies Cookie bag.
	 * @return bool
	 */
	public static function has_wp_logged_in_cookie( array $cookies ) {
		foreach ( $cookies as $name => $value ) {
			if ( 0 === strpos( (string) $name, 'wordpress_logged_in_' ) && '' !== (string) $value ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the request method should undergo POST/JSON/upload inspection.
	 *
	 * @param array $server Server variables.
	 * @return string Normalized method ('POST', 'PUT', 'PATCH') or empty string if not inspectable.
	 */
	public static function get_inspectable_method( array $server ) {
		$method = isset( $server['REQUEST_METHOD'] ) ? strtoupper( trim( (string) $server['REQUEST_METHOD'] ) ) : '';
		if ( 'POST' === $method ) {
			return 'POST';
		}
		if ( ( 'PUT' === $method || 'PATCH' === $method ) && self::is_json_request( $server ) ) {
			return $method;
		}
		return '';
	}

	/**
	 * Whether the request Content-Type indicates JSON.
	 *
	 * @param array $server Server variables.
	 * @return bool
	 */
	public static function is_json_request( array $server ) {
		$ct = '';
		if ( ! empty( $server['CONTENT_TYPE'] ) ) {
			$ct = (string) $server['CONTENT_TYPE'];
		} elseif ( ! empty( $server['HTTP_CONTENT_TYPE'] ) ) {
			$ct = (string) $server['HTTP_CONTENT_TYPE'];
		}
		if ( '' === $ct ) {
			return false;
		}
		$ct = strtolower( trim( explode( ';', $ct, 2 )[0] ) );
		return ( 'application/json' === $ct || '+json' === substr( $ct, -5 ) );
	}

	/**
	 * Whether a field name should never be inspected (passwords and 2FA codes).
	 *
	 * @param string $field_path Field key or flattened path (e.g. billing[password]).
	 * @return bool
	 */
	public static function should_skip_field( $field_path ) {
		$field_path = strtolower( trim( (string) $field_path ) );
		if ( '' === $field_path ) {
			return false;
		}

		$exact_skip = array(
			'pwd',
			'pass',
			'password',
			'pass1',
			'pass2',
			'user_pass',
			'secnin_2fa_code',
			'twofa-code',
			'admin-2fa-code',
			'2fa_code',
			'totp_code',
			'authcode',
			'recovery_code',
			'backup_code',
			'email_code',
			'secnin_email_code',
		);

		$parts = preg_split( '/[\[\]\.]+/', $field_path, -1, PREG_SPLIT_NO_EMPTY );
		if ( ! is_array( $parts ) ) {
			$parts = array( $field_path );
		}

		foreach ( $parts as $part ) {
			if ( in_array( $part, $exact_skip, true ) ) {
				return true;
			}
			if ( false !== strpos( $part, 'password' ) || false !== strpos( $part, '2fa' ) || false !== strpos( $part, 'twofa' ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Normalize a candidate string for narrow pattern matching:
	 * urldecode once, lowercase, collapse whitespace.
	 *
	 * @param string $value Raw value.
	 * @return string
	 */
	public static function normalize_value( $value ) {
		$decoded = urldecode( (string) $value );
		$lower   = strtolower( $decoded );
		$clean   = preg_replace( '/\s+/', ' ', $lower );
		return is_string( $clean ) ? trim( $clean ) : trim( $lower );
	}

	/**
	 * Detect binary payloads that should not be regex-scanned as text.
	 *
	 * @param string $value Candidate string.
	 * @return bool
	 */
	public static function is_binary_value( $value ) {
		if ( '' === $value ) {
			return false;
		}
		if ( false !== strpos( $value, "\0" ) ) {
			return true;
		}
		$sample = substr( $value, 0, 512 );
		$len    = strlen( $sample );
		if ( 0 === $len ) {
			return false;
		}
		$control = 0;
		for ( $i = 0; $i < $len; $i++ ) {
			$ord = ord( $sample[ $i ] );
			if ( $ord < 32 && 9 !== $ord && 10 !== $ord && 13 !== $ord ) {
				++$control;
			}
		}
		return ( ( $control / $len ) > 0.10 );
	}

	/**
	 * Inspect POST body, JSON body, and uploaded files.
	 *
	 * Returns match metadata without any submitted value, or false if clean.
	 *
	 * @param array       $server   Server variables.
	 * @param array       $post     Unslashed POST fields.
	 * @param array       $files    Uploaded files ($_FILES shape).
	 * @param array       $rules    post_body rules (rule_name => regex without delimiters).
	 * @param string|null $raw_body Optional pre-read raw body (pass null to read php://input lazily for JSON).
	 * @return array|false
	 */
	public static function inspect( array $server, array $post, array $files, array $rules, $raw_body = null ) {
		$method = self::get_inspectable_method( $server );
		if ( '' === $method ) {
			return false;
		}

		// 1. Uploads (POST only).
		if ( 'POST' === $method && ! empty( $files ) ) {
			$upload_match = self::inspect_files( $files );
			if ( false !== $upload_match ) {
				return $upload_match;
			}
		}

		if ( empty( $rules ) ) {
			return false;
		}

		$budget = self::MAX_REQUEST_BYTES;

		// 2. Form-encoded / multipart POST fields (POST only).
		if ( 'POST' === $method && ! empty( $post ) ) {
			$match = self::inspect_array( $post, $rules, $budget );
			if ( false !== $match ) {
				return $match;
			}
		}

		// 3. JSON body (POST, PUT, PATCH with JSON Content-Type).
		if ( $budget > 0 && self::is_json_request( $server ) ) {
			$body = $raw_body;
			if ( null === $body ) {
				$body = self::read_json_input( $server );
			}
			if ( is_string( $body ) && '' !== $body && ! self::is_binary_value( $body ) ) {
				$decoded = json_decode( $body, true );
				if ( is_array( $decoded ) ) {
					$match = self::inspect_array( $decoded, $rules, $budget );
					if ( false !== $match ) {
						return $match;
					}
				} elseif ( is_string( $decoded ) && '' !== $decoded ) {
					$match = self::inspect_scalar( 'json_body', $decoded, $rules, $budget );
					if ( false !== $match ) {
						return $match;
					}
				}
			}
		}

		return false;
	}

	/**
	 * Safely read JSON request body from php://input within size caps.
	 *
	 * @param array $server Server variables.
	 * @return string
	 */
	private static function read_json_input( array $server ) {
		if ( isset( $server['CONTENT_LENGTH'] ) && is_numeric( $server['CONTENT_LENGTH'] ) ) {
			$len = (int) $server['CONTENT_LENGTH'];
			if ( $len <= 0 || $len > self::MAX_JSON_CONTENT_LENGTH ) {
				return '';
			}
		}
		$raw = @file_get_contents( 'php://input', false, null, 0, self::MAX_REQUEST_BYTES + 1 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! is_string( $raw ) || '' === $raw || strlen( $raw ) > self::MAX_REQUEST_BYTES ) {
			return '';
		}
		return $raw;
	}

	/**
	 * Recursively inspect a nested array of POST/JSON values.
	 *
	 * @param array  $data   Input array.
	 * @param array  $rules  post_body rules.
	 * @param int    $budget Remaining byte budget for this request (passed by reference).
	 * @param string $prefix Current flattened key prefix.
	 * @param int    $depth  Current recursion depth.
	 * @return array|false
	 */
	private static function inspect_array( array $data, array $rules, &$budget, $prefix = '', $depth = 0 ) {
		if ( $depth > self::MAX_ARRAY_DEPTH || $budget <= 0 ) {
			return false;
		}

		foreach ( $data as $key => $value ) {
			if ( $budget <= 0 ) {
				break;
			}
			$key_str    = (string) $key;
			$field_path = ( '' === $prefix ) ? $key_str : $prefix . '[' . $key_str . ']';

			if ( self::should_skip_field( $field_path ) ) {
				continue;
			}

			if ( is_array( $value ) ) {
				$nested = self::inspect_array( $value, $rules, $budget, $field_path, $depth + 1 );
				if ( false !== $nested ) {
					return $nested;
				}
				continue;
			}

			if ( is_string( $value ) ) {
				$match = self::inspect_scalar( $field_path, $value, $rules, $budget );
				if ( false !== $match ) {
					return $match;
				}
			}
		}

		return false;
	}

	/**
	 * Inspect a single scalar string value against post_body rules.
	 *
	 * @param string $field_path Flattened field name.
	 * @param string $value      Candidate string.
	 * @param array  $rules      post_body rules.
	 * @param int    $budget     Remaining byte budget (passed by reference).
	 * @return array|false
	 */
	private static function inspect_scalar( $field_path, $value, array $rules, &$budget ) {
		if ( '' === $value || strlen( $value ) < 4 || $budget <= 0 ) {
			return false;
		}
		if ( self::is_binary_value( $value ) ) {
			return false;
		}

		$slice_len = min( strlen( $value ), self::MAX_VALUE_BYTES, $budget );
		if ( $slice_len <= 0 ) {
			return false;
		}
		$candidate = ( $slice_len < strlen( $value ) ) ? substr( $value, 0, $slice_len ) : $value;
		$budget   -= strlen( $candidate );

		$normalized = self::normalize_value( $candidate );
		if ( '' === $normalized ) {
			return false;
		}

		foreach ( $rules as $rule_key => $pattern ) {
			if ( ! is_string( $pattern ) || '' === $pattern ) {
				continue;
			}
			if ( @preg_match( '#' . $pattern . '#i', $normalized ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				return array(
					'surface'      => 'post_body',
					'rule'         => (string) $rule_key,
					'matched_rule' => 'post_body:' . (string) $rule_key,
					'field'        => self::sanitize_field_name( $field_path ),
				);
			}
		}

		return false;
	}

	/**
	 * Inspect $_FILES for dangerous PHP extensions or PHP open tags in the first 4 KB.
	 *
	 * @param array $files $_FILES array.
	 * @return array|false
	 */
	public static function inspect_files( array $files ) {
		foreach ( $files as $field => $entry ) {
			if ( ! is_array( $entry ) || ! isset( $entry['name'] ) ) {
				continue;
			}
			$items = self::normalize_file_entry( $entry, (string) $field );
			foreach ( $items as $item ) {
				$name     = isset( $item['name'] ) ? (string) $item['name'] : '';
				$tmp_name = isset( $item['tmp_name'] ) ? (string) $item['tmp_name'] : '';
				$error    = isset( $item['error'] ) ? (int) $item['error'] : 0;
				$f_name   = isset( $item['field'] ) ? (string) $item['field'] : (string) $field;

				// UPLOAD_ERR_NO_FILE === 4.
				if ( 4 === $error || '' === trim( $name ) ) {
					continue;
				}

				if ( self::has_dangerous_php_filename( $name ) ) {
					return array(
						'surface'      => 'upload',
						'rule'         => 'php_extension',
						'matched_rule' => 'upload:php_extension',
						'field'        => self::sanitize_field_name( $f_name ),
					);
				}

				if ( '' !== $tmp_name && is_file( $tmp_name ) && is_readable( $tmp_name ) ) {
					$head = @file_get_contents( $tmp_name, false, null, 0, self::UPLOAD_SNIFF_BYTES ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
					// Require structured PHP syntax after <?php or <?= to avoid random 3-byte "<?=" collisions in binary image data.
					$php_tag_pattern = '/<\?php(?:[\s(\/]|$)|<\?=\s*(?:\$[a-z_][a-z0-9_]*|`[^`\x00-\x08\x0b\x0c\x0e-\x1f]{1,80}`|(?:eval|assert|system|shell_exec|passthru|exec|popen|proc_open|base64_decode|gzinflate|gzuncompress|str_rot13|include(?:_once)?|require(?:_once)?|file_get_contents|file_put_contents|call_user_func(?:_array)?|create_function|preg_replace|unserialize|phpinfo)\s*\(|[\'"][^\'"\x00-\x08\x0b\x0c\x0e-\x1f]{1,80}[\'"]\s*(?:;|\?>))/i';
					if ( is_string( $head ) && '' !== $head && preg_match( $php_tag_pattern, $head ) ) {
						return array(
							'surface'      => 'upload',
							'rule'         => 'php_content',
							'matched_rule' => 'upload:php_content',
							'field'        => self::sanitize_field_name( $f_name ),
						);
					}
				}
			}
		}

		return false;
	}

	/**
	 * Whether a filename contains a PHP executable extension anywhere in the name,
	 * including double extensions (x.php.jpg) and trailing dot/space tricks.
	 *
	 * @param string $filename Original uploaded filename.
	 * @return bool
	 */
	public static function has_dangerous_php_filename( $filename ) {
		$clean = str_replace( "\0", '', (string) $filename );
		$base  = basename( str_replace( '\\', '/', $clean ) );
		if ( '' === $base ) {
			return false;
		}
		return (bool) preg_match( '/\.(?:php[3-8]?|phtml|phar|pht|phps)(?:\.|[\s\.\x00]*$)/i', $base );
	}

	/**
	 * Flatten PHP's single or nested multi-file $_FILES entry into a list of file records.
	 *
	 * @param array  $entry Entry from $_FILES[ $field ].
	 * @param string $field Field name.
	 * @return array<int, array{field:string,name:string,tmp_name:string,error:int}>
	 */
	private static function normalize_file_entry( array $entry, $field ) {
		$names = isset( $entry['name'] ) ? $entry['name'] : '';
		$tmps  = isset( $entry['tmp_name'] ) ? $entry['tmp_name'] : '';
		$errs  = isset( $entry['error'] ) ? $entry['error'] : 0;

		if ( ! is_array( $names ) ) {
			return array(
				array(
					'field'    => $field,
					'name'     => (string) $names,
					'tmp_name' => is_string( $tmps ) ? $tmps : '',
					'error'    => is_numeric( $errs ) ? (int) $errs : 0,
				),
			);
		}

		$out = array();
		self::flatten_file_tree( $names, $tmps, $errs, $field, $out, 0 );
		return $out;
	}

	/**
	 * Recursively flatten nested $_FILES trees.
	 *
	 * @param mixed  $names Names node.
	 * @param mixed  $tmps  Tmp names node.
	 * @param mixed  $errs  Errors node.
	 * @param string $field Field path.
	 * @param array  $out   Accumulator.
	 * @param int    $depth Current recursion depth.
	 * @return void
	 */
	private static function flatten_file_tree( $names, $tmps, $errs, $field, array &$out, $depth ) {
		if ( $depth > self::MAX_ARRAY_DEPTH || ! is_array( $names ) ) {
			return;
		}
		foreach ( $names as $k => $v ) {
			$sub_field = $field . '[' . (string) $k . ']';
			$sub_tmp   = ( is_array( $tmps ) && array_key_exists( $k, $tmps ) ) ? $tmps[ $k ] : '';
			$sub_err   = ( is_array( $errs ) && array_key_exists( $k, $errs ) ) ? $errs[ $k ] : 0;
			if ( is_array( $v ) ) {
				self::flatten_file_tree( $v, $sub_tmp, $sub_err, $sub_field, $out, $depth + 1 );
			} else {
				$out[] = array(
					'field'    => $sub_field,
					'name'     => (string) $v,
					'tmp_name' => is_string( $sub_tmp ) ? $sub_tmp : '',
					'error'    => is_numeric( $sub_err ) ? (int) $sub_err : 0,
				);
			}
		}
	}

	/**
	 * Sanitize a field name for safe logging (never includes submitted values).
	 *
	 * @param string $field Raw field path.
	 * @return string
	 */
	private static function sanitize_field_name( $field ) {
		$clean = preg_replace( '/[^a-zA-Z0-9_\-\[\]\.]/', '', (string) $field );
		if ( ! is_string( $clean ) || '' === $clean ) {
			return 'unknown';
		}
		return substr( $clean, 0, 120 );
	}
}
