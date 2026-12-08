<?php
/**
 * Cloud Firewall utility helpers (IP/CIDR, string, crawler UA).
 *
 * @package WPSecurityNinja\Plugin
 */

namespace WPSecurityNinja\Plugin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'WF_SN_CF_AI_CRAWLER_RANGES' ) ) {
	define( 'WF_SN_CF_AI_CRAWLER_RANGES', 'wf_sn_cf_ai_crawler_ranges' );
}

if ( ! defined( 'WF_SN_CF_VALIDATED_CRAWLERS' ) ) {
	define( 'WF_SN_CF_VALIDATED_CRAWLERS', 'wf_sn_cf_validated_crawlers' );
}

/**
 * Class Wf_sn_cf_Utils
 *
 * Static helpers for the cloud firewall; used to keep cloud-firewall.php maintainable.
 */
class Wf_sn_cf_Utils {

	/**
	 * Whether the current request's User-Agent is a known social/link-preview crawler.
	 *
	 * Used to allow these crawlers through the Block IP Network (GBN) so link previews
	 * (e.g. Facebook, LinkedIn, Twitter) work without whitelisting IP ranges.
	 *
	 * @since  5.267
	 * @return bool True if UA matches the filterable list (or list is empty after filter), false otherwise.
	 */
	public static function is_social_crawler_ua() {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? $_SERVER['HTTP_USER_AGENT'] : '';
		if ( '' === $ua || ! is_string( $ua ) ) {
			return false;
		}

		$default = array(
			'facebookexternalhit',
			'Facebot',
			'LinkedInBot',
			'Twitterbot',
			'Slackbot-LinkExpanding',
			'Discordbot',
		);
		$list    = apply_filters( 'securityninja_social_crawler_user_agents', $default );
		if ( ! is_array( $list ) ) {
			$list = array();
		}

		foreach ( $list as $item ) {
			if ( '' !== $item && stripos( $ua, $item ) !== false ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Checks if haystack ends with needle.
	 *
	 * @author  javalc6 at gmail dot com
	 * @since   v0.0.1
	 * @param   string $haystack
	 * @param   string $needle
	 * @return  bool
	 */
	public static function string_ends_with( $haystack, $needle ) {
		$length = strlen( $needle );
		return $length > 0 ? substr( $haystack, -$length ) === $needle : true;
	}

	/**
	 * Whether an IP is private, loopback, or otherwise non-public (not routable on the internet).
	 *
	 * @since 5.288
	 * @param mixed $ip IP address string.
	 * @return bool
	 */
	public static function is_non_public_ip( $ip ) {
		return is_string( $ip ) && '' !== $ip
			&& filter_var( $ip, FILTER_VALIDATE_IP )
			&& ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/**
	 * Sanitize IP / CIDR allowlist entries. Drops invalid values.
	 *
	 * @param mixed $entries Raw list (array or newline string).
	 * @return string[]
	 */
	public static function sanitize_allowlist_ips( $entries ) {
		if ( is_string( $entries ) ) {
			$entries = preg_split( '/\r\n|\r|\n/', $entries );
		}
		if ( ! is_array( $entries ) ) {
			return array();
		}

		$out = array();
		foreach ( $entries as $entry ) {
			$entry = sanitize_text_field( trim( (string) $entry ) );
			if ( '' === $entry ) {
				continue;
			}
			$valid = (bool) filter_var( $entry, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 )
				|| (bool) filter_var( $entry, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 );
			if ( ! $valid && false !== strpos( $entry, '/' ) ) {
				$valid = class_exists( __NAMESPACE__ . '\\Wf_sn_cf' ) && Wf_sn_cf::isValidCIDR( $entry );
			}
			if ( $valid ) {
				$out[] = $entry;
			}
		}

		return array_values( array_unique( $out ) );
	}

	/**
	 * Sanitize user-agent allowlist substrings.
	 *
	 * Entries shorter than 3 characters are dropped so an empty or 1-char
	 * filter value cannot allow every request through.
	 *
	 * @param mixed $entries Raw list (array or newline string).
	 * @return string[]
	 */
	public static function sanitize_allowlist_user_agents( $entries ) {
		if ( is_string( $entries ) ) {
			$entries = preg_split( '/\r\n|\r|\n/', $entries );
		}
		if ( ! is_array( $entries ) ) {
			return array();
		}

		$out   = array();
		$count = 0;
		foreach ( $entries as $entry ) {
			if ( $count >= 100 ) {
				break;
			}
			$entry = sanitize_text_field( trim( (string) $entry ) );
			if ( '' === $entry ) {
				continue;
			}
			if ( function_exists( 'mb_substr' ) ) {
				$entry = mb_substr( $entry, 0, 200 );
			} else {
				$entry = substr( $entry, 0, 200 );
			}
			$len = function_exists( 'mb_strlen' ) ? mb_strlen( $entry ) : strlen( $entry );
			if ( $len < 3 ) {
				continue;
			}
			$out[] = $entry;
			++$count;
		}

		return array_values( array_unique( $out ) );
	}

	/**
	 * IPs / CIDR ranges from the wf_sn_cf_allowlist_ips developer filter.
	 *
	 * Works in Free and Pro. Merge with the stored whitelist so every firewall
	 * layer that calls is_whitelisted() honors developer allowlists.
	 *
	 * Example (mu-plugin or theme):
	 *
	 *     add_filter( 'wf_sn_cf_allowlist_ips', function ( $ips ) {
	 *         $ips[] = '203.0.113.10';
	 *         $ips[] = '198.51.100.0/24';
	 *         return $ips;
	 *     } );
	 *
	 * Early WAF note: this filter is evaluated when the WAF config is written
	 * (settings save, option updates that call Secnin_Waf_Config::sync_all,
	 * plugin activate/deactivate, daily cloud-firewall / prune-banned cron,
	 * and plugin-update runtime refresh). Changes apply to the early WAF after
	 * the next config sync.
	 *
	 * @return string[]
	 */
	public static function get_filter_allowlist_ips() {
		$raw = apply_filters( 'wf_sn_cf_allowlist_ips', array() );
		return self::sanitize_allowlist_ips( $raw );
	}

	/**
	 * User-agent substrings from the wf_sn_cf_allowlist_user_agents filter.
	 *
	 * Case-insensitive substrings that skip 8G / bad-query user-agent blocks
	 * (and bad-bot style UA checks that use the same allowlist helper).
	 *
	 * Example (mu-plugin or theme):
	 *
	 *     add_filter( 'wf_sn_cf_allowlist_user_agents', function ( $agents ) {
	 *         $agents[] = 'MyMonitorBot';
	 *         return $agents;
	 *     } );
	 *
	 * Early WAF note: baked into the WAF config at sync time (same triggers as
	 * wf_sn_cf_allowlist_ips). Filter changes apply to the early WAF after the
	 * next config sync.
	 *
	 * @return string[]
	 */
	public static function get_filter_allowlist_user_agents() {
		$raw = apply_filters( 'wf_sn_cf_allowlist_user_agents', array() );
		return self::sanitize_allowlist_user_agents( $raw );
	}

	/**
	 * Merge a stored whitelist with developer filter IPs.
	 *
	 * @param mixed $whitelist Stored whitelist array.
	 * @return string[]
	 */
	public static function merge_whitelist_with_filter( $whitelist ) {
		$stored = is_array( $whitelist ) ? $whitelist : array();
		$merged = array_merge( $stored, self::get_filter_allowlist_ips() );
		return array_values( array_unique( array_map( 'strval', $merged ) ) );
	}

	/**
	 * Checks if an IP is whitelisted (exact IP or CIDR).
	 *
	 * Also honors the wf_sn_cf_allowlist_ips developer filter (Free and Pro).
	 *
	 * @author  Lars Koudal
	 * @since   v0.0.1
	 * @param   mixed $ip        IP address.
	 * @param   mixed $whitelist Array of IPs or CIDR strings.
	 * @return  bool
	 */
	public static function is_whitelisted( $ip, $whitelist ) {
		if ( ! is_array( $whitelist ) ) {
			$whitelist = array();
		}

		$whitelist = self::merge_whitelist_with_filter( $whitelist );

		foreach ( $whitelist as $key => $wip ) {
			$wip = trim( (string) $wip );
			if ( '' === $wip ) {
				continue;
			}
			if ( strpos( $wip, '/' ) !== false ) {
				if ( self::ipCIDRMatch( $ip, $wip ) ) {
					return true;
				}
			} elseif ( $ip === $wip ) {
				return true;
			}
		}

		// Loopback equivalence: whitelisting either 127.0.0.1 or ::1 covers both forms.
		if ( in_array( $ip, array( '127.0.0.1', '::1' ), true ) ) {
			$alternate = ( '127.0.0.1' === $ip ) ? '::1' : '127.0.0.1';
			foreach ( $whitelist as $wip ) {
				$wip = trim( (string) $wip );
				if ( $alternate === $wip ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * ipCIDRMatch.
	 *
	 * @author  Unknown
	 * @author  Lars Koudal
	 * @since   v0.0.1
	 * @param   string $ip   The IP address to check.
	 * @param   string $cidr The CIDR range to check against.
	 * @return  bool         True if the IP matches the CIDR range, false otherwise.
	 */
	public static function ipCIDRMatch( $ip, $cidr ) {
		$c      = explode( '/', $cidr );
		$subnet = isset( $c[0] ) ? $c[0] : null;
		$mask   = isset( $c[1] ) ? (int) $c[1] : null;

		if ( filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$ip_version = 'v4';
		} elseif ( filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$ip_version = 'v6';
		} else {
			return false;
		}

		switch ( $ip_version ) {
			case 'v4':
				if ( null === $mask || $mask < 0 || $mask > 32 ) {
					return false;
				}
				return self::IPv4Match( $ip, $subnet, $mask );
			case 'v6':
				if ( null === $mask || $mask < 0 || $mask > 128 ) {
					return false;
				}
				return self::IPv6Match( $ip, $subnet, $mask );
			default:
				return false;
		}
	}

	/**
	 * Count addresses represented by a cloud blocklist option (wf_sn_cf_ips).
	 *
	 * Used on the Firewall admin page. Must not fatal on PHP 8+ when a CIDR mask
	 * is a non-numeric string, a group is a flat CIDR string, or keys are missing.
	 *
	 * @since 5.304
	 * @param mixed $ips Option value from wf_sn_cf_ips.
	 * @return int
	 */
	public static function count_cloud_list_addresses( $ips ) {
		if ( ! is_array( $ips ) ) {
			return 0;
		}

		$total = 0;

		if ( isset( $ips['subnets'] ) && is_array( $ips['subnets'] ) ) {
			foreach ( $ips['subnets'] as $subnet ) {
				if ( is_string( $subnet ) ) {
					$total += self::ipv4_cidr_host_count( $subnet );
					continue;
				}
				if ( ! is_array( $subnet ) ) {
					continue;
				}
				foreach ( $subnet as $sub ) {
					if ( is_string( $sub ) ) {
						$total += self::ipv4_cidr_host_count( $sub );
					}
				}
			}
		}

		if ( isset( $ips['ips'] ) && is_array( $ips['ips'] ) ) {
			$total += count( $ips['ips'] );
		}

		return $total;
	}

	/**
	 * Number of IPv4 addresses represented by a CIDR.
	 *
	 * Returns 0 for invalid or non-numeric masks so PHP 8 does not throw
	 * "Unsupported operand types: int - string".
	 *
	 * @since 5.304
	 * @param string $cidr CIDR string, optionally wrapped in single quotes.
	 * @return int
	 */
	private static function ipv4_cidr_host_count( $cidr ) {
		$cidr  = str_replace( "'", '', $cidr );
		$parts = explode( '/', $cidr, 2 );
		if ( ! isset( $parts[1] ) ) {
			return 0;
		}

		$mask_raw = trim( $parts[1] );
		if ( '' === $mask_raw || ! ctype_digit( $mask_raw ) ) {
			return 0;
		}

		$mask = (int) $mask_raw;
		if ( $mask < 0 || $mask > 32 ) {
			return 0;
		}

		return (int) pow( 2, 32 - $mask );
	}

	/**
	 * IPv6 mask to byte array (for CIDR matching).
	 *
	 * @author  Unknown
	 * @since   v0.0.1
	 * @param   int $subnet_mask
	 * @return  string
	 */
	private static function IPv6MaskToByteArray( $subnet_mask ) {
		$addr = str_repeat( 'f', intdiv( $subnet_mask, 4 ) );
		switch ( $subnet_mask % 4 ) {
			case 0:
				break;
			case 1:
				$addr .= '8';
				break;
			case 2:
				$addr .= 'c';
				break;
			case 3:
				$addr .= 'e';
				break;
		}
		$addr = str_pad( $addr, 32, '0' );
		$addr = pack( 'H*', $addr );
		return $addr;
	}

	/**
	 * IPv6 address match against subnet.
	 *
	 * @author  Unknown
	 * @author  Lars Koudal
	 * @since   v0.0.1
	 * @param   string $address       Address to check.
	 * @param   string $subnet_address Subnet address.
	 * @param   int    $subnet_mask   Subnet mask.
	 * @return  bool
	 */
	private static function IPv6Match( $address, $subnet_address, $subnet_mask ) {
		if (
			! filter_var( $subnet_address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ||
			null === $subnet_mask ||
			'' === $subnet_mask ||
			$subnet_mask < 0 ||
			$subnet_mask > 128
		) {
			return false;
		}

		$subnet = inet_pton( $subnet_address );
		$addr   = inet_pton( $address );

		if ( false === $subnet || false === $addr ) {
			return false;
		}

		$bin_mask = self::IPv6MaskToByteArray( $subnet_mask );
		return ( $addr & $bin_mask ) === $subnet;
	}

	/**
	 * IPv4 address match against subnet.
	 *
	 * @author  Unknown
	 * @since   v0.0.1
	 * @param   string $address       Address to check.
	 * @param   string $subnet_address Subnet address.
	 * @param   int    $subnet_mask   Subnet mask.
	 * @return  bool
	 */
	private static function IPv4Match( $address, $subnet_address, $subnet_mask ) {
		if ( ! filter_var( $subnet_address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) || null === $subnet_mask || '' === $subnet_mask || $subnet_mask < 0 || $subnet_mask > 32 ) {
			return false;
		}

		$address         = ip2long( $address );
		$subnet_address  = ip2long( $subnet_address );
		$mask            = -1 << ( 32 - $subnet_mask );
		$subnet_address &= $mask;
		return ( $address & $mask ) === $subnet_address;
	}

	/**
	 * Max IPs remembered in wf_sn_cf_validated_crawlers (FIFO).
	 *
	 * @since 5.302
	 */
	const VALIDATED_CRAWLERS_MAX = 200;

	/**
	 * Read a per-IP lookup cache entry.
	 *
	 * Persistent only when an external object cache is present. Never writes to wp_options.
	 *
	 * @since 5.302
	 * @param string $key Transient key (without _transient_ prefix).
	 * @return mixed Cached value, or false on miss.
	 */
	public static function get_ip_lookup_cache( $key ) {
		if ( ! is_string( $key ) || '' === $key ) {
			return false;
		}
		if ( ! wp_using_ext_object_cache() ) {
			return false;
		}
		return get_transient( $key );
	}

	/**
	 * Store a per-IP lookup cache entry.
	 *
	 * Writes a WordPress transient only when an external object cache is present.
	 *
	 * @since 5.302
	 * @param string $key   Transient key (without _transient_ prefix).
	 * @param mixed  $value Value to cache.
	 * @param int    $ttl   TTL in seconds.
	 * @return void
	 */
	public static function set_ip_lookup_cache( $key, $value, $ttl ) {
		if ( ! is_string( $key ) || '' === $key ) {
			return;
		}
		if ( ! wp_using_ext_object_cache() ) {
			return;
		}
		set_transient( $key, $value, (int) $ttl );
	}

	/**
	 * Classic search/SEO crawler UA tokens that may justify reverse-DNS confirmation.
	 *
	 * Filterable via secnin_cf_crawler_ua_tokens.
	 *
	 * @since 5.302
	 * @return string[]
	 */
	public static function get_classic_crawler_ua_tokens() {
		$default = array(
			'Googlebot',
			'GoogleOther',
			'Google-InspectionTool',
			'bingbot',
			'msnbot',
			'Baiduspider',
			'Applebot',
			'AhrefsBot',
			'SemrushBot',
			'DuckDuckBot',
			'YandexBot',
			'Yandex',
			'Slurp',
			'PetalBot',
			'CCBot',
			'facebookexternalhit',
			'Facebot',
			'Sogou',
			'Swiftbot',
		);

		$list = apply_filters( 'secnin_cf_crawler_ua_tokens', $default );
		if ( ! is_array( $list ) ) {
			return array();
		}

		$out = array();
		foreach ( $list as $token ) {
			if ( is_string( $token ) && '' !== $token ) {
				$out[] = $token;
			}
		}

		return $out;
	}

	/**
	 * Whether the User-Agent looks like a classic crawler that needs PTR confirmation.
	 *
	 * @since 5.302
	 * @param string $ua Sanitized User-Agent.
	 * @return bool
	 */
	public static function ua_looks_like_classic_crawler( $ua ) {
		if ( ! is_string( $ua ) || '' === $ua ) {
			return false;
		}

		foreach ( self::get_classic_crawler_ua_tokens() as $token ) {
			if ( false !== stripos( $ua, $token ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Hostname suffixes accepted for classic crawler reverse-DNS confirmation.
	 *
	 * @since 5.302
	 * @return string[]
	 */
	public static function get_classic_crawler_host_suffixes() {
		return array(
			'.crawl.baidu.com',
			'.crawl.baidu.jp',
			'.search.msn.com',
			'.google.com',
			'.googlebot.com',
			'.crawl.yahoo.net',
			'.yandex.ru',
			'.yandex.net',
			'.yandex.com',
			'.petalsearch.com',
			'applebot.apple.com',
			'.ahrefs.com',
			'.semrush.com',
			'.duckduckgo.com',
			'facebookexternalhit.com',
			'.commoncrawl.org',
			'.googleother.com',
			'.google-inspectiontool.com',
			'.swiftype.com',
			'.sogou.com',
			'.yahoo.com',
			'.bing.com',
		);
	}

	/**
	 * Remember a validated crawler IP with a hard FIFO cap.
	 *
	 * @since 5.302
	 * @param string $ip Client IP.
	 * @return void
	 */
	public static function remember_validated_crawler( $ip ) {
		if ( ! is_string( $ip ) || '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return;
		}

		$list = get_option( WF_SN_CF_VALIDATED_CRAWLERS, array() );
		if ( ! is_array( $list ) ) {
			$list = array();
		}

		if ( in_array( $ip, $list, true ) ) {
			return;
		}

		$list[] = $ip;
		while ( count( $list ) > self::VALIDATED_CRAWLERS_MAX ) {
			array_shift( $list );
		}

		update_option( WF_SN_CF_VALIDATED_CRAWLERS, array_values( $list ), false );
	}

	/**
	 * Map User-Agent substrings to official published-prefix JSON URLs (OpenAI, Perplexity, Anthropic).
	 *
	 * @since 5.277
	 * @param string $ua Sanitized User-Agent.
	 * @return string[] Unique HTTPS feed URLs.
	 */
	public static function get_ai_crawler_feed_urls_for_ua( $ua ) {
		if ( '' === $ua ) {
			return array();
		}

		static $token_to_url = null;
		if ( null === $token_to_url ) {
			$token_to_url = array(
				'GPTBot'           => 'https://openai.com/gptbot.json',
				'ChatGPT-User'     => 'https://openai.com/chatgpt-user.json',
				'OAI-SearchBot'    => 'https://openai.com/searchbot.json',
				'PerplexityBot'    => 'https://www.perplexity.com/perplexitybot.json',
				'Perplexity-User'  => 'https://www.perplexity.com/perplexity-user.json',
				'ClaudeBot'        => 'https://claude.com/crawling/bots.json',
				'Claude-User'      => 'https://claude.com/crawling/bots.json',
				'Claude-SearchBot' => 'https://claude.com/crawling/bots.json',
			);
		}

		$urls = array();
		foreach ( $token_to_url as $token => $url ) {
			if ( false !== strpos( $ua, $token ) ) {
				$urls[ $url ] = true;
			}
		}

		return array_keys( $urls );
	}

	/**
	 * Return CIDRs for a feed: fresh cache, stale cache with opportunistic refresh, or empty.
	 *
	 * @since 5.277
	 * @param string $feed_url HTTPS URL.
	 * @return string[]
	 */
	public static function get_ai_crawler_cidrs_for_feed_url( $feed_url ) {
		$ttl = DAY_IN_SECONDS;

		$option = get_option( WF_SN_CF_AI_CRAWLER_RANGES, array() );
		if ( ! is_array( $option ) ) {
			$option = array();
		}
		$sources = isset( $option['sources'] ) && is_array( $option['sources'] ) ? $option['sources'] : array();

		$cached = isset( $sources[ $feed_url ] ) && is_array( $sources[ $feed_url ] ) ? $sources[ $feed_url ] : null;
		$now    = time();

		if ( $cached && ! empty( $cached['cidrs'] ) && is_array( $cached['cidrs'] ) && isset( $cached['fetched_at'] ) ) {
			$age = $now - (int) $cached['fetched_at'];
			if ( $age < $ttl ) {
				return $cached['cidrs'];
			}
			$fresh = self::fetch_and_store_ai_crawler_ranges( $feed_url );
			if ( is_array( $fresh ) && ! empty( $fresh ) ) {
				return $fresh;
			}
			return $cached['cidrs'];
		}

		$fresh = self::fetch_and_store_ai_crawler_ranges( $feed_url );
		return is_array( $fresh ) ? $fresh : array();
	}

	/**
	 * Extract CIDR strings from OpenAI/Perplexity-style prefix JSON.
	 *
	 * @since 5.277
	 * @param array $data Decoded JSON (top-level).
	 * @return string[]
	 */
	private static function parse_ai_provider_prefixes_json( $data ) {
		if ( ! is_array( $data ) || empty( $data['prefixes'] ) || ! is_array( $data['prefixes'] ) ) {
			return array();
		}

		$cidrs = array();
		foreach ( $data['prefixes'] as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}
			if ( ! empty( $row['ipv4Prefix'] ) && is_string( $row['ipv4Prefix'] ) ) {
				$cidrs[] = $row['ipv4Prefix'];
			}
			if ( ! empty( $row['ipv6Prefix'] ) && is_string( $row['ipv6Prefix'] ) ) {
				$cidrs[] = $row['ipv6Prefix'];
			}
		}

		return array_values( array_unique( array_filter( $cidrs ) ) );
	}

	/**
	 * Fetch provider JSON and persist under WF_SN_CF_AI_CRAWLER_RANGES.
	 *
	 * @since 5.277
	 * @param string $feed_url HTTPS URL only.
	 * @return string[]|null CIDR list on success, null on failure.
	 */
	private static function fetch_and_store_ai_crawler_ranges( $feed_url ) {
		if ( ! is_string( $feed_url ) || '' === $feed_url ) {
			return null;
		}
		if ( 0 !== strpos( $feed_url, 'https://' ) ) {
			return null;
		}

		$response = wp_remote_get(
			$feed_url,
			array(
				'timeout'     => 4,
				'redirection' => 5,
				'user-agent'  => 'WordPress/' . get_bloginfo( 'version' ) . '; ' . home_url( '/' ),
			)
		);

		if ( is_wp_error( $response ) ) {
			self::store_ai_crawler_last_error( $feed_url, $response->get_error_message() );
			return null;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $code ) {
			self::store_ai_crawler_last_error( $feed_url, 'HTTP ' . $code );
			return null;
		}

		$body = wp_remote_retrieve_body( $response );
		if ( '' === $body ) {
			self::store_ai_crawler_last_error( $feed_url, 'empty body' );
			return null;
		}

		$data  = json_decode( $body, true );
		$cidrs = self::parse_ai_provider_prefixes_json( $data );
		if ( empty( $cidrs ) ) {
			self::store_ai_crawler_last_error( $feed_url, 'no prefixes' );
			return null;
		}

		$option = get_option( WF_SN_CF_AI_CRAWLER_RANGES, array() );
		if ( ! is_array( $option ) ) {
			$option = array();
		}
		if ( ! isset( $option['sources'] ) || ! is_array( $option['sources'] ) ) {
			$option['sources'] = array();
		}
		$option['sources'][ $feed_url ] = array(
			'fetched_at' => time(),
			'cidrs'      => $cidrs,
		);
		$option['last_error'] = '';
		update_option( WF_SN_CF_AI_CRAWLER_RANGES, $option, false );

		return $cidrs;
	}

	/**
	 * Record last AI crawler range fetch error (debugging).
	 *
	 * @since 5.277
	 * @param string $feed_url Feed URL.
	 * @param string $message  Short error message.
	 */
	private static function store_ai_crawler_last_error( $feed_url, $message ) {
		$option = get_option( WF_SN_CF_AI_CRAWLER_RANGES, array() );
		if ( ! is_array( $option ) ) {
			$option = array();
		}
		$option['last_error'] = array(
			'feed'    => $feed_url,
			'message' => $message,
			'at'      => time(),
		);
		update_option( WF_SN_CF_AI_CRAWLER_RANGES, $option, false );
	}

	/**
	 * Cloudflare proxy CIDR ranges (snapshot for header-trust only, not blocking).
	 *
	 * @return string[]
	 */
	public static function get_cloudflare_proxy_cidrs() {
		return array(
			'173.245.48.0/20',
			'103.21.244.0/22',
			'103.22.200.0/22',
			'103.31.4.0/22',
			'141.101.64.0/18',
			'108.162.192.0/18',
			'190.93.240.0/20',
			'188.114.96.0/20',
			'197.234.240.0/22',
			'198.41.128.0/17',
			'162.158.0.0/15',
			'104.16.0.0/13',
			'104.24.0.0/14',
			'172.64.0.0/13',
			'131.0.72.0/22',
			'2400:cb00::/32',
			'2606:4700::/32',
			'2803:f800::/32',
			'2405:b500::/32',
			'2405:8100::/32',
			'2a06:98c0::/29',
			'2c0f:f248::/32',
		);
	}

	/**
	 * Whether an IP belongs to a Cloudflare proxy range (for trusting CF-Connecting-IP).
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public static function is_cloudflare_proxy_ip( $ip ) {
		if ( ! is_string( $ip ) || '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		foreach ( self::get_cloudflare_proxy_cidrs() as $cidr ) {
			if ( self::ipCIDRMatch( $ip, $cidr ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Extract the first valid IP from a header value (comma-separated list).
	 *
	 * @param string $raw Raw header value.
	 * @return string|false
	 */
	public static function first_valid_ip_from_header( $raw ) {
		if ( ! is_string( $raw ) || '' === $raw ) {
			return false;
		}
		foreach ( explode( ',', $raw ) as $part ) {
			$ip = trim( $part );
			if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				return $ip;
			}
		}
		return false;
	}

	/**
	 * Maximum trusted proxy CIDR entries (user-configured).
	 */
	const MAX_TRUSTED_PROXY_CIDRS = 32;

	/**
	 * Whether a string is a valid proxy CIDR or IP for trusted-proxy lists.
	 *
	 * @param string $entry Raw entry.
	 * @return bool
	 */
	public static function is_valid_proxy_cidr_entry( $entry ) {
		if ( ! is_string( $entry ) || '' === $entry ) {
			return false;
		}
		if ( class_exists( __NAMESPACE__ . '\\Wf_Sn_Cf_Ip_Management' ) ) {
			return null !== \WPSecurityNinja\Plugin\Wf_Sn_Cf_Ip_Management::sanitize_ip_or_cidr( $entry );
		}
		if ( filter_var( $entry, FILTER_VALIDATE_IP ) ) {
			return true;
		}
		$parts = explode( '/', $entry, 2 );
		if ( 2 !== count( $parts ) ) {
			return false;
		}
		$subnet = $parts[0];
		$mask   = (int) $parts[1];
		if ( filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return $mask >= 0 && $mask <= 32;
		}
		if ( filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return $mask >= 0 && $mask <= 128;
		}
		return false;
	}

	/**
	 * Sanitize user trusted proxy CIDR list (dedupe, cap, reject open ranges).
	 *
	 * @param mixed $raw Raw option value or newline string.
	 * @return string[]
	 */
	public static function sanitize_trusted_proxy_cidrs( $raw ) {
		if ( is_string( $raw ) ) {
			$raw = preg_split( '/\r\n|\r|\n/', $raw );
		}
		if ( ! is_array( $raw ) ) {
			return array();
		}

		$out = array();
		foreach ( $raw as $line ) {
			if ( count( $out ) >= self::MAX_TRUSTED_PROXY_CIDRS ) {
				break;
			}
			$line = trim( (string) $line );
			if ( '' === $line ) {
				continue;
			}
			if ( in_array( $line, array( '0.0.0.0/0', '::/0' ), true ) ) {
				continue;
			}
			if ( ! self::is_valid_proxy_cidr_entry( $line ) ) {
				continue;
			}
			if ( class_exists( __NAMESPACE__ . '\\Wf_Sn_Cf_Ip_Management' ) ) {
				$normalized = \WPSecurityNinja\Plugin\Wf_Sn_Cf_Ip_Management::sanitize_ip_or_cidr( $line );
				if ( null === $normalized ) {
					continue;
				}
				$line = $normalized;
			}
			if ( ! in_array( $line, $out, true ) ) {
				$out[] = $line;
			}
		}

		/**
		 * Filter the sanitized trusted proxy CIDR list before it is stored or used.
		 *
		 * @param string[] $out Sanitized CIDR list.
		 */
		return apply_filters( 'wf_sn_trusted_proxy_cidrs', $out );
	}

	/**
	 * Whether REMOTE_ADDR is a trusted proxy (Cloudflare snapshot or user CIDR list).
	 *
	 * @param string        $ip          IP to test (typically REMOTE_ADDR).
	 * @param string[]|null $user_cidrs  Optional pre-sanitized user CIDR list.
	 * @return bool
	 */
	public static function is_trusted_proxy_ip( $ip, $user_cidrs = null ) {
		if ( ! is_string( $ip ) || '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		if ( self::is_cloudflare_proxy_ip( $ip ) ) {
			return true;
		}
		if ( null === $user_cidrs ) {
			return false;
		}
		$user_cidrs = self::sanitize_trusted_proxy_cidrs( $user_cidrs );
		foreach ( $user_cidrs as $cidr ) {
			if ( self::ipCIDRMatch( $ip, $cidr ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether REMOTE_ADDR may supply X-Forwarded-For / X-Real-IP.
	 *
	 * True for private/loopback peers (e.g. local nginx → php-fpm), Cloudflare,
	 * and configured Trusted proxy CIDRs. Public peers without a trusted range
	 * cannot spoof those headers.
	 *
	 * @param string     $remote_addr    REMOTE_ADDR.
	 * @param array|null $user_proxy_cidrs Trusted proxy CIDRs.
	 * @return bool
	 */
	public static function peer_may_forward_client_ip( $remote_addr, $user_proxy_cidrs = null ) {
		if ( self::is_non_public_ip( $remote_addr ) ) {
			return true;
		}
		return self::is_trusted_proxy_ip( $remote_addr, $user_proxy_cidrs );
	}
}
