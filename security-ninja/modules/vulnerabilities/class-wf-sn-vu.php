<?php

namespace WPSecurityNinja\Plugin;

if ( !defined( 'ABSPATH' ) ) {
    exit;
}
class Wf_Sn_Vu {
    public static $options = null;

    /**
     * Vuln list CDN URLs (resolved at runtime so the definitions CDN base is not hardcoded).
     *
     * @var array<string, string>|null
     */
    public static $api_urls = null;

    /**
     * Resolve vuln CDN object URLs from the shared definitions CDN base.
     *
     * @return array<string, string>
     */
    public static function get_api_urls() {
        if ( null === self::$api_urls ) {
            self::$api_urls = array(
                'plugins'   => Utils::get_definitions_cdn_url( 'plugin_vulns.jsonl' ),
                'themes'    => Utils::get_definitions_cdn_url( 'theme_vulns.jsonl' ),
                'wordpress' => Utils::get_definitions_cdn_url( 'wp_vulns.jsonl' ),
            );
        }
        return self::$api_urls;
    }

    /**
     * init plugin
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Tuesday, January 12th, 2021.
     * @return  void
     */
    public static function init() {
        self::get_api_urls();
        self::$options = self::get_options();
        add_action( 'admin_init', array(__NAMESPACE__ . '\\wf_sn_vu', 'admin_init') );
        add_filter( 'sn_tabs', array(__NAMESPACE__ . '\\wf_sn_vu', 'sn_tabs'), 2 );
        add_action( 'admin_notices', array(__NAMESPACE__ . '\\wf_sn_vu', 'admin_notice_vulnerabilities') );
        add_action( 'init', array(__NAMESPACE__ . '\\wf_sn_vu', 'schedule_cron_jobs') );
        add_action( 'secnin_update_vuln_list', array(__NAMESPACE__ . '\\wf_sn_vu', 'update_vuln_list') );
        // Dedicated one-off hook for MainWP so a remote refresh is not blocked by the recurring schedule.
        add_action( 'secnin_mainwp_update_vuln_list', array(__NAMESPACE__ . '\\wf_sn_vu', 'update_vuln_list') );
        add_action( 'secnin_scan_vulnerabilities', array(__NAMESPACE__ . '\\wf_sn_vu', 'run_vulnerability_scan') );
        add_action( 'secnin_daily_vulnerability_warning_check', array(__NAMESPACE__ . '\\wf_sn_vu', 'daily_vulnerability_check') );
        add_action(
            'upgrader_process_complete',
            array(__NAMESPACE__ . '\\wf_sn_vu', 'do_action_upgrader_process_complete'),
            10,
            2
        );
        add_action( 'delete_theme', array(__NAMESPACE__ . '\\wf_sn_vu', 'do_action_upgrader_process_complete') );
        add_action( 'delete_plugin', array(__NAMESPACE__ . '\\wf_sn_vu', 'do_action_upgrader_process_complete') );
        // Add AJAX handlers for manual vulnerability scan
        add_action( 'wp_ajax_secnin_manual_vuln_scan', array(__NAMESPACE__ . '\\wf_sn_vu', 'handle_manual_vuln_scan') );
        add_action( 'wp_ajax_nopriv_secnin_manual_vuln_scan', array(__NAMESPACE__ . '\\wf_sn_vu', 'handle_manual_vuln_scan_denied') );
        // Add admin scripts for manual scan functionality
        add_action( 'admin_enqueue_scripts', array(__NAMESPACE__ . '\\wf_sn_vu', 'enqueue_admin_scripts') );
    }

    /**
     * daily_vulnerability_check.
     *
     * Runs a fresh scan for email warnings. Never emails from a lock/stale
     * fallback. Skips when a scan is already running and schedules one retry.
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, June 7th, 2024.
     * @version v1.1.0  Tuesday, September 8th, 2026. Finished-scan only; prune; fingerprint mute.
     * @return  void
     */
    public static function daily_vulnerability_check() {
        self::get_options();
        if ( empty( self::$options['enable_email_notice'] ) ) {
            return;
        }
        if ( get_transient( 'secnin_vuln_scan_running' ) ) {
            self::maybe_schedule_vulnerability_email_retry();
            return;
        }
        $timestamp_before = (int) get_option( 'wf_sn_vulnerabilities_cache_timestamp', 0 );
        $vulns = self::return_vulnerabilities( array(
            'force'        => true,
            'respect_lock' => true,
        ) );
        // respect_lock skip signal when another scan holds the lock.
        if ( false === $vulns ) {
            self::maybe_schedule_vulnerability_email_retry();
            return;
        }
        $timestamp_after = (int) get_option( 'wf_sn_vulnerabilities_cache_timestamp', 0 );
        if ( $timestamp_after <= 0 || $timestamp_after <= $timestamp_before ) {
            // Scan did not finish storing results (lock race or no-op). Do not email stale cache.
            self::maybe_schedule_vulnerability_email_retry();
            return;
        }
        $vulns = self::prune_vulnerabilities_for_email( $vulns );
        $vulns = self::apply_email_grace_window( $vulns );
        if ( empty( $vulns['plugins'] ) && empty( $vulns['themes'] ) && empty( $vulns['wordpress'] ) ) {
            return;
        }
        if ( self::should_mute_vulnerability_email( $vulns ) ) {
            return;
        }
        self::send_vulnerability_email( $vulns );
    }

    /**
     * Schedule a one-shot retry of the daily warning check when a scan lock was held.
     *
     * @return void
     */
    public static function maybe_schedule_vulnerability_email_retry() {
        if ( get_transient( 'secnin_vuln_email_retry_scheduled' ) ) {
            return;
        }
        set_transient( 'secnin_vuln_email_retry_scheduled', 1, 15 * MINUTE_IN_SECONDS );
        wp_schedule_single_event( time() + 6 * MINUTE_IN_SECONDS, 'secnin_daily_vulnerability_warning_check' );
    }

    /**
     * Drop plugin/theme/core rows that are no longer installed or no longer vulnerable.
     *
     * Email-path safety net only. Does not mutate the stored scan cache.
     *
     * @param array $vulns Scan result array.
     * @return array Pruned result (always an array with plugins/themes/wordpress keys when present).
     */
    public static function prune_vulnerabilities_for_email( $vulns ) {
        if ( !is_array( $vulns ) ) {
            return array();
        }
        global $wp_version;
        if ( !function_exists( 'get_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $installed_plugins = get_plugins();
        $plugin_slug_map = array();
        foreach ( $installed_plugins as $key => $plugin_data ) {
            $slug = strtok( $key, '/' );
            if ( !empty( $slug ) ) {
                $plugin_slug_map[$slug] = $plugin_data;
            }
        }
        $theme_slug_map = array();
        foreach ( wp_get_themes() as $theme ) {
            $theme_slug_map[$theme->stylesheet] = array(
                'Name'    => $theme->get( 'Name' ),
                'Version' => $theme->get( 'Version' ),
            );
        }
        $ignored_set = array();
        if ( !empty( self::$options['ignored_plugin_slugs'] ) ) {
            $ignored_slugs = array_filter( array_map( 'trim', explode( "\n", self::$options['ignored_plugin_slugs'] ) ) );
            $ignored_set = array_fill_keys( $ignored_slugs, true );
        }
        $pruned = array();
        if ( !empty( $vulns['plugins'] ) && is_array( $vulns['plugins'] ) ) {
            foreach ( $vulns['plugins'] as $slug => $row ) {
                if ( !is_array( $row ) || isset( $ignored_set[$slug] ) || !isset( $plugin_slug_map[$slug] ) ) {
                    continue;
                }
                if ( self::installed_version_still_vulnerable( $plugin_slug_map[$slug]['Version'], $row ) ) {
                    $pruned['plugins'][$slug] = $row;
                }
            }
        }
        if ( !empty( $vulns['themes'] ) && is_array( $vulns['themes'] ) ) {
            foreach ( $vulns['themes'] as $slug => $row ) {
                if ( !is_array( $row ) || isset( $ignored_set[$slug] ) || !isset( $theme_slug_map[$slug] ) ) {
                    continue;
                }
                if ( self::installed_version_still_vulnerable( $theme_slug_map[$slug]['Version'], $row ) ) {
                    $pruned['themes'][$slug] = $row;
                }
            }
        }
        if ( !empty( $vulns['wordpress'] ) && is_array( $vulns['wordpress'] ) ) {
            foreach ( $vulns['wordpress'] as $key => $row ) {
                if ( !is_array( $row ) ) {
                    continue;
                }
                if ( self::installed_version_still_vulnerable( $wp_version, $row ) ) {
                    $pruned['wordpress'][$key] = $row;
                }
            }
        }
        return $pruned;
    }

    /**
     * Normalize a version string for version_compare only.
     *
     * Trims whitespace, strips a leading v/V and leading dots. Values that are
     * still not digit-led are treated as empty. Never rtrim( $ver, '.0' ): that
     * character class turns 5.10.0 into 5.1.
     *
     * @param mixed $version Raw version value.
     * @return string Digits-led version or empty string.
     */
    public static function normalize_version_for_compare( $version ) {
        $version = trim( (string) $version );
        $version = ltrim( $version, "vV" );
        $version = ltrim( $version, '.' );
        if ( '' === $version || !preg_match( '/^\\d/', $version ) ) {
            return '';
        }
        return $version;
    }

    /**
     * First affected version for a row, if known.
     *
     * Prefers optional feed field versionStartIncluding. When that field is
     * absent or empty, parses a strict "from X through|before Y" phrase from
     * the description. Ignores n/a and 0.
     *
     * @param array $row Vulnerability row.
     * @return string Normalized start version or empty string.
     */
    public static function get_version_start_including( $row ) {
        if ( !is_array( $row ) ) {
            return '';
        }
        $has_start_field = isset( $row['versionStartIncluding'] ) && is_string( $row['versionStartIncluding'] ) && '' !== $row['versionStartIncluding'];
        if ( $has_start_field ) {
            return self::normalize_version_for_compare( $row['versionStartIncluding'] );
        }
        $description = ( isset( $row['description'] ) ? (string) $row['description'] : '' );
        if ( '' === $description ) {
            return '';
        }
        if ( !preg_match( '/\\bfrom\\s+v?(\\d[\\w.]*)\\s+(?:through|before)\\s+v?\\d/i', $description, $matches ) ) {
            return '';
        }
        $candidate = ( isset( $matches[1] ) ? (string) $matches[1] : '' );
        if ( '' === $candidate || '0' === $candidate || 0 === strcasecmp( $candidate, 'n/a' ) ) {
            return '';
        }
        return self::normalize_version_for_compare( $candidate );
    }

    /**
     * Whether an installed version still matches a vulnerability row's version rules.
     *
     * Shared by email prune, legacy scans, and the streaming dashboard scans.
     * Do not fall through from a failed EndExcluding check into Impact on the same row.
     *
     * @param string $installed_version Installed version string.
     * @param array  $row               Vulnerability row.
     * @return bool
     */
    public static function installed_version_still_vulnerable( $installed_version, $row ) {
        if ( !is_array( $row ) ) {
            return false;
        }
        $installed = self::normalize_version_for_compare( $installed_version );
        if ( '' === $installed ) {
            return false;
        }
        $start = self::get_version_start_including( $row );
        if ( '' !== $start && version_compare( $installed, $start, '<' ) ) {
            return false;
        }
        if ( isset( $row['versionEndExcluding'] ) && '' !== $row['versionEndExcluding'] ) {
            $end_excluding = self::normalize_version_for_compare( $row['versionEndExcluding'] );
            if ( '' !== $end_excluding ) {
                return version_compare( $installed, $end_excluding, '<' );
            }
        }
        if ( isset( $row['versionImpact'] ) && '' !== $row['versionImpact'] ) {
            $impact = self::normalize_version_for_compare( $row['versionImpact'] );
            if ( '' !== $impact ) {
                return version_compare( $installed, $impact, '<=' );
            }
        }
        return false;
    }

    /**
     * Build the vulnerability result row shape used by the dashboard scanners.
     *
     * @param array  $decoded_line Feed row.
     * @param string $name         Plugin or theme name.
     * @param string $installed    Installed version.
     * @return array
     */
    private static function build_vulnerability_match_data( $decoded_line, $name, $installed ) {
        $vulnerability_data = array(
            'name'             => $name,
            'desc'             => ( isset( $decoded_line['description'] ) ? $decoded_line['description'] : '' ),
            'installedVersion' => $installed,
            'CVE_ID'           => ( isset( $decoded_line['CVE_ID'] ) ? $decoded_line['CVE_ID'] : '' ),
            'refs'             => ( isset( $decoded_line['refs'] ) ? $decoded_line['refs'] : array() ),
        );
        $end_raw = ( isset( $decoded_line['versionEndExcluding'] ) ? (string) $decoded_line['versionEndExcluding'] : '' );
        if ( '' !== $end_raw && '' !== self::normalize_version_for_compare( $end_raw ) ) {
            $vulnerability_data['versionEndExcluding'] = $decoded_line['versionEndExcluding'];
            return $vulnerability_data;
        }
        if ( isset( $decoded_line['versionImpact'] ) ) {
            $vulnerability_data['versionImpact'] = $decoded_line['versionImpact'];
        }
        if ( isset( $decoded_line['recommendation'] ) ) {
            $vulnerability_data['recommendation'] = $decoded_line['recommendation'];
        }
        return $vulnerability_data;
    }

    /**
     * Build a stable fingerprint for a vulnerability result set (email mute key).
     *
     * @param array $vulns Vulnerability results.
     * @return string MD5 fingerprint.
     */
    public static function get_vulnerability_email_fingerprint( $vulns ) {
        $parts = array();
        if ( !is_array( $vulns ) ) {
            return md5( '' );
        }
        foreach ( array('plugins', 'themes', 'wordpress') as $type ) {
            if ( empty( $vulns[$type] ) || !is_array( $vulns[$type] ) ) {
                continue;
            }
            foreach ( $vulns[$type] as $slug => $row ) {
                $cve = ( is_array( $row ) && isset( $row['CVE_ID'] ) ? (string) $row['CVE_ID'] : '' );
                $parts[] = $type . '|' . $slug . '|' . $cve;
            }
        }
        sort( $parts );
        return md5( implode( "\n", $parts ) );
    }

    /**
     * Whether the same CVE set was already emailed within the last 24 hours.
     *
     * @param array $vulns Pruned vulnerability results.
     * @return bool True when the email should be skipped.
     */
    public static function should_mute_vulnerability_email( $vulns ) {
        $fingerprint = self::get_vulnerability_email_fingerprint( $vulns );
        $stored = get_option( 'wf_sn_vu_last_email_hash', false );
        if ( !is_array( $stored ) || empty( $stored['fingerprint'] ) ) {
            return false;
        }
        if ( (string) $stored['fingerprint'] !== $fingerprint ) {
            return false;
        }
        $sent_at = ( isset( $stored['sent_at'] ) ? (int) $stored['sent_at'] : 0 );
        if ( $sent_at <= 0 ) {
            return false;
        }
        return time() - $sent_at < DAY_IN_SECONDS;
    }

    /**
     * Persist last-email timestamp and fingerprint after a warning is sent.
     *
     * @param array $vulns Vulnerability results that were emailed.
     * @return void
     */
    public static function record_vulnerability_email_sent( $vulns ) {
        update_option( 'wf_sn_vu_last_email', current_time( 'mysql' ), false );
        update_option( 'wf_sn_vu_last_email_hash', array(
            'fingerprint' => self::get_vulnerability_email_fingerprint( $vulns ),
            'sent_at'     => time(),
        ), false );
    }

    /**
     * Configured email grace window in days (0 means send immediately).
     *
     * @return int 0-14
     */
    public static function get_email_grace_days() {
        $options = self::get_options();
        $days = 0;
        if ( is_array( $options ) && isset( $options['email_grace_days'] ) ) {
            $days = (int) $options['email_grace_days'];
        }
        if ( $days < 0 ) {
            $days = 0;
        }
        if ( $days > 14 ) {
            $days = 14;
        }
        return $days;
    }

    /**
     * Drop findings first seen less than the grace window ago.
     *
     * Dashboard and Events Logger are unchanged. Only the email path should call this.
     * First-seen timestamps are stored only while a grace window is set. Findings
     * that are updated away before the window ends never reach the email.
     *
     * @param array $vulns Pruned vulnerability results.
     * @return array Findings that have passed the grace window.
     */
    public static function apply_email_grace_window( $vulns ) {
        if ( !is_array( $vulns ) ) {
            return array();
        }
        $days = self::get_email_grace_days();
        if ( $days <= 0 ) {
            return $vulns;
        }
        $now = time();
        $stored = get_option( 'wf_sn_vu_email_first_seen', array() );
        if ( !is_array( $stored ) ) {
            $stored = array();
        }
        $next = array();
        $kept = array();
        foreach ( array('plugins', 'themes', 'wordpress') as $type ) {
            if ( empty( $vulns[$type] ) || !is_array( $vulns[$type] ) ) {
                continue;
            }
            foreach ( $vulns[$type] as $slug => $row ) {
                $cve = ( is_array( $row ) && isset( $row['CVE_ID'] ) ? (string) $row['CVE_ID'] : '' );
                $key = $type . '|' . $slug . '|' . $cve;
                $first = ( isset( $stored[$key] ) ? (int) $stored[$key] : $now );
                if ( $first <= 0 ) {
                    $first = $now;
                }
                $next[$key] = $first;
                if ( $now - $first >= $days * DAY_IN_SECONDS ) {
                    $kept[$type][$slug] = $row;
                }
            }
        }
        update_option( 'wf_sn_vu_email_first_seen', $next, false );
        return $kept;
    }

    /**
     * do_action_upgrader_process_complete.
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, May 13th, 2022.
     * @return  void
     */
    public static function do_action_upgrader_process_complete() {
        if ( self::$options['enable_vulns'] ) {
            delete_transient( 'wf_sn_return_vulnerabilities' );
            // Keep last known results visible; mark cache stale and rescan in the background.
            update_option( 'wf_sn_vulnerabilities_cache_timestamp', 0, false );
            self::schedule_vulnerability_scan();
        }
    }

    /**
     * Get options.
     *
     * @since   v0.0.1
     * @return  array The options array.
     */
    public static function get_options() {
        // Return cached options if available
        if ( !is_null( self::$options ) ) {
            return self::$options;
        }
        // Fetch options from the database or any other storage
        $options = get_option( 'wf_sn_vu_settings_group' );
        $defaults = array(
            'enable_vulns'              => true,
            'enable_outdated'           => false,
            'enable_admin_notification' => true,
            'enable_email_notice'       => false,
            'email_notice_recipient'    => '',
            'email_grace_days'          => 0,
            'ignored_plugin_slugs'      => '',
        );
        // Ensure $options is an array
        if ( !is_array( $options ) ) {
            $options = array();
        }
        // Merge defaults with the actual options, prioritizing actual options
        self::$options = array_merge( $defaults, $options );
        // Return the merged options
        return self::$options;
    }

    /**
     * Get stored file validators (ETag, Last-Modified) for a vulnerability file type.
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 23rd, 2026.
     * @param   string  $type File type: 'plugins', 'themes', or 'WordPress'.
     * @return  array|false Array with validators or false if not found.
     */
    public static function get_file_validators( $type ) {
        // Validate type against allowed values.
        if ( !isset( self::get_api_urls()[$type] ) ) {
            return false;
        }
        $option_key = 'wf_sn_vu_file_validators_' . sanitize_key( $type );
        $validators = get_option( $option_key, false );
        if ( false === $validators || !is_array( $validators ) ) {
            return false;
        }
        return $validators;
    }

    /**
     * Save file validators (ETag, Last-Modified) for a vulnerability file type.
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 23rd, 2026.
     * @param   string  $type           File type: 'plugins', 'themes', or 'WordPress'.
     * @param   string  $etag           ETag string (preserve quotes/W/ prefix).
     * @param   string  $last_modified  Last-Modified string.
     * @param   int     $last_checked   Timestamp of last check attempt.
     * @param   int     $last_success   Timestamp of last successful update (0 if not set).
     * @param   string  $last_error     Last error message/status code (empty if none).
     * @return  boolean True on success, false on failure.
     */
    public static function save_file_validators(
        $type,
        $etag = '',
        $last_modified = '',
        $last_checked = 0,
        $last_success = 0,
        $last_error = ''
    ) {
        // Validate type against allowed values.
        if ( !isset( self::get_api_urls()[$type] ) ) {
            return false;
        }
        $option_key = 'wf_sn_vu_file_validators_' . sanitize_key( $type );
        $data = array(
            'stored_etag'          => sanitize_text_field( $etag ),
            'stored_last_modified' => sanitize_text_field( $last_modified ),
            'last_checked_ts'      => absint( $last_checked ),
            'last_success_ts'      => absint( $last_success ),
            'last_error'           => sanitize_text_field( $last_error ),
        );
        // Use false as third parameter to prevent autoloading.
        return update_option( $option_key, $data, false );
    }

    /**
     * Check if content is likely valid JSONL format.
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 23rd, 2026.
     * @param   string  $content Content to check.
     * @return  boolean True if likely JSONL, false otherwise.
     */
    public static function is_likely_jsonl( $content ) {
        if ( !is_string( $content ) || '' === $content ) {
            return false;
        }
        // Gzip and other binary payloads often contain 0x0A bytes, so a newline
        // is not enough. JSONL records start with '{'.
        $trimmed = ltrim( $content );
        return '' !== $trimmed && '{' === $trimmed[0];
    }

    /**
     * Whether a string starts with gzip magic bytes (0x1f 0x8b).
     *
     * @since 5.296
     * @param string $payload Raw bytes.
     * @return bool
     */
    public static function is_gzip_payload( $payload ) {
        if ( !is_string( $payload ) || strlen( $payload ) < 2 ) {
            return false;
        }
        $magic_bytes = unpack( 'C2', substr( $payload, 0, 2 ) );
        return is_array( $magic_bytes ) && 0x1f === $magic_bytes[1] && 0x8b === $magic_bytes[2];
    }

    /**
     * Turn a downloaded vuln-feed body into plaintext JSONL.
     *
     * Handles origin (raw gzip), CDN Content-Encoding (HTTP already decoded),
     * double-gzip, and plaintext JSONL. Never calls gzdecode() unless magic matches.
     *
     * @since 5.296
     * @param string $body Raw HTTP body.
     * @return string JSONL or empty string.
     */
    public static function normalize_vuln_feed_body( $body ) {
        if ( !is_string( $body ) || '' === $body ) {
            return '';
        }
        $payload = $body;
        for ($i = 0; $i < 2; $i++) {
            if ( !self::is_gzip_payload( $payload ) ) {
                break;
            }
            if ( !function_exists( 'gzdecode' ) ) {
                return '';
            }
            $decoded = gzdecode( $payload );
            if ( false === $decoded || '' === $decoded ) {
                return '';
            }
            $payload = $decoded;
        }
        return ( self::is_likely_jsonl( $payload ) ? $payload : '' );
    }

    /**
     * Register settings on admin init
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @return  void
     */
    public static function admin_init() {
        register_setting( 'wf_sn_vu_settings_group', 'wf_sn_vu_settings_group', array(__NAMESPACE__ . '\\wf_sn_vu', 'sanitize_settings') );
        // Add AJAX handlers
        add_action( 'wp_ajax_secnin_download_all_vuln_files', array(__NAMESPACE__ . '\\wf_sn_vu', 'handle_download_all_vuln_files') );
    }

    /**
     * Schedule cron jobs on 'init'
     *
     * @since   v0.0.1
     * @return  void
     */
    public static function schedule_cron_jobs() {
        if ( !wp_next_scheduled( 'secnin_daily_vulnerability_warning_check' ) ) {
            wp_schedule_event( time() + 10, 'daily', 'secnin_daily_vulnerability_warning_check' );
        }
        $scheduled_event = wp_next_scheduled( 'secnin_update_vuln_list' );
        // Free version logic, executed only if the premium block above did not run
        if ( !$scheduled_event ) {
            wp_schedule_event( time(), 'weekly', 'secnin_update_vuln_list' );
        } else {
            $current_schedule = wp_get_schedule( 'secnin_update_vuln_list' );
            if ( 'weekly' !== $current_schedule ) {
                wp_clear_scheduled_hook( 'secnin_update_vuln_list' );
                wp_schedule_event( time(), 'weekly', 'secnin_update_vuln_list' );
            }
        }
    }

    /**
     * Tab filter
     *
     * @since   v0.0.1
     * @param   array $tabs The existing tabs.
     * @return  array The modified tabs array.
     */
    public static function sn_tabs( $tabs ) {
        $vuln_tab = array(
            'id'       => 'sn_vuln',
            'class'    => '',
            'label'    => __( 'Vulnerabilities', 'security-ninja' ),
            'callback' => array(__NAMESPACE__ . '\\wf_sn_vu', 'render_vuln_page'),
        );
        // Check if notification bubles enabled.
        if ( self::$options['enable_admin_notification'] ) {
            try {
                $return_vuln_count = self::return_vuln_count();
                if ( $return_vuln_count ) {
                    $vuln_tab['count'] = $return_vuln_count;
                }
            } catch ( \Exception $e ) {
                // Intentional: leave count unset so tab renders without badge.
                unset($e);
            }
        }
        $done = 0;
        $tabcount = count( $tabs );
        for ($i = 0; $i < $tabcount; $i++) {
            if ( 'sn_vuln' === $tabs[$i]['id'] ) {
                $tabs[$i] = $vuln_tab;
                $done = 1;
                break;
            }
        }
        if ( !$done ) {
            $tabs[] = $vuln_tab;
        }
        return $tabs;
    }

    /**
     * Strips http:// or https://
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @param   string  $url    Default: ''
     * @return  mixed
     */
    public static function remove_http( $url = '' ) {
        if ( !is_string( $url ) ) {
            $url = ( is_scalar( $url ) ? (string) $url : '' );
        }
        if ( '' === $url ) {
            return '';
        }
        if ( strpos( $url, 'http://' ) === 0 ) {
            $url = substr( $url, 7 );
        } elseif ( strpos( $url, 'https://' ) === 0 ) {
            $url = substr( $url, 8 );
        }
        return $url;
    }

    /**
     * Render a single vulnerability reference list item.
     * Refs from the vulnerability DB may omit name (or url); never assume both exist.
     *
     * @param object $ref Decoded reference object.
     * @return string HTML list item, or empty string when unusable.
     */
    private static function format_vuln_ref_list_item( $ref ) {
        if ( !is_object( $ref ) ) {
            return '';
        }
        $ref_url = '';
        if ( isset( $ref->url ) && is_string( $ref->url ) ) {
            $ref_url = $ref->url;
        }
        if ( '' === $ref_url ) {
            return '';
        }
        $ref_label = '';
        if ( isset( $ref->name ) && is_string( $ref->name ) && '' !== $ref->name ) {
            $ref_label = $ref->name;
        } else {
            $ref_label = $ref_url;
        }
        return '<li><a href="' . esc_url( $ref_url ) . '" target="_blank" class="exlink" rel="noopener">' . esc_html( self::remove_http( $ref_label ) ) . '</a></li>';
    }

    /**
     * Function to get the file and save it locally.
     * Uses atomic writes to prevent corruption.
     *
     * @author  Unknown
     * @since   v0.0.1
     * @version v1.0.0  Tuesday, July 25th, 2023.
     * @version v1.0.1  Friday, October 13th, 2023.
     * @version v1.0.2  Friday, January 23rd, 2026.
     * @version v1.0.3  Sunday, August 2nd, 2026. Support binary gzip payloads.
     * @param   mixed   $file_content File contents (plaintext JSONL or binary gzip).
     * @param   mixed   $filename     Target filename within the vulns directory.
     * @param   bool    $binary       When true, skip JSONL validation (for gzip bytes).
     * @return  boolean
     */
    public static function get_file_and_save( $file_content, $filename, $binary = false ) {
        if ( !is_string( $file_content ) && !is_numeric( $file_content ) || '' === $file_content || empty( $filename ) ) {
            return false;
        }
        // Sanity check: ensure content looks like JSONL (plaintext writes only).
        if ( !$binary && !self::is_likely_jsonl( $file_content ) ) {
            return false;
        }
        // Allowlist only. sanitize_file_name() turns plugins_vulns.jsonl.gz into
        // plugins_vulns.jsonl_.gz (jsonl is not a WP mime), so the UI never finds the file.
        $allowed_names = array(
            'plugins_vulns.jsonl.gz',
            'themes_vulns.jsonl.gz',
            'wordpress_vulns.jsonl.gz',
            'plugins_vulns.jsonl',
            'themes_vulns.jsonl',
            'wordpress_vulns.jsonl'
        );
        $filename = basename( (string) $filename );
        if ( !in_array( $filename, $allowed_names, true ) ) {
            return false;
        }
        $upload_dir = wp_upload_dir();
        $sn_dir = trailingslashit( $upload_dir['basedir'] ) . 'security-ninja/vulns/';
        require_once ABSPATH . 'wp-admin/includes/file.php';
        global $wp_filesystem;
        if ( empty( $wp_filesystem ) && !WP_Filesystem() ) {
            return false;
        }
        // Create directory without trying to chown
        if ( !file_exists( $sn_dir ) ) {
            wp_mkdir_p( $sn_dir );
            // Set directory permissions but don't try to chown
            $wp_filesystem->chmod( $sn_dir, 0755 );
            // Create .htaccess to prevent direct access
            $htaccess_content = "deny from all\n";
            file_put_contents( $sn_dir . '.htaccess', $htaccess_content );
        }
        // Atomic write: write to temp file first.
        $temp_filename = $filename . '.tmp';
        $temp_path = $sn_dir . $temp_filename;
        $final_path = $sn_dir . $filename;
        // Defense-in-depth: Validate paths stay within intended directory.
        $real_sn_dir = realpath( $sn_dir );
        $real_temp_path = realpath( dirname( $temp_path ) );
        $real_final_path = realpath( dirname( $final_path ) );
        if ( false === $real_sn_dir || false === $real_temp_path || false === $real_final_path ) {
            return false;
        }
        // Ensure paths are within the intended directory (prevent directory traversal).
        if ( 0 !== strpos( $real_temp_path, $real_sn_dir ) || 0 !== strpos( $real_final_path, $real_sn_dir ) ) {
            return false;
        }
        // Write to temp file with lock.
        $temp_written = file_put_contents( $temp_path, $file_content, LOCK_EX );
        if ( false === $temp_written ) {
            return false;
        }
        // Verify temp file is valid (lightweight check).
        if ( $binary ) {
            $temp_bytes = file_get_contents( $temp_path );
            if ( false === $temp_bytes || !self::is_gzip_payload( $temp_bytes ) ) {
                wp_delete_file( $temp_path );
                return false;
            }
            if ( !self::vuln_file_has_valid_records( $temp_path, 1 ) ) {
                wp_delete_file( $temp_path );
                return false;
            }
        } elseif ( !self::is_likely_jsonl( file_get_contents( $temp_path ) ) ) {
            wp_delete_file( $temp_path );
            return false;
        }
        // PHP rename on the same filesystem. WP_Filesystem::move can report success
        // on FTP/SSH while the PHP path in uploads never gets the file.
        $renamed = @rename( $temp_path, $final_path );
        // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.rename_rename -- Atomic replace of local vuln DB.
        if ( !$renamed ) {
            $renamed = $wp_filesystem->move( $temp_path, $final_path, true );
        }
        if ( !$renamed || !is_file( $final_path ) || !is_readable( $final_path ) ) {
            wp_delete_file( $temp_path );
            return false;
        }
        return true;
    }

    /**
     * Download vulnerability file using conditional GET (ETag/Last-Modified).
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 23rd, 2026.
     * @param   string  $type File type: 'plugins', 'themes', or 'WordPress'.
     * @param   string  $url  Base URL for the vulnerability file.
     * @return  array|false Array with result info on success, false on failure.
     */
    public static function download_vuln_file_with_conditional_get( $type, $url ) {
        // Validate type against allowed values.
        if ( !isset( self::get_api_urls()[$type] ) ) {
            return false;
        }
        // Validate URL is from whitelisted API URLs (security: prevent arbitrary URL downloads).
        $api_urls = self::get_api_urls();
        if ( !isset( $api_urls[$type] ) || $api_urls[$type] !== $url ) {
            return false;
        }
        // Retrieve stored validators for this file type.
        $validators = self::get_file_validators( $type );
        $stored_etag = false;
        $stored_last_modified = false;
        if ( $validators ) {
            $stored_etag = ( !empty( $validators['stored_etag'] ) ? $validators['stored_etag'] : false );
            $stored_last_modified = ( !empty( $validators['stored_last_modified'] ) ? $validators['stored_last_modified'] : false );
        }
        // Never send If-None-Match when the local file is missing, or a 304
        // "success" leaves the site with no vulnerability database.
        $have_local_file = (bool) self::resolve_vuln_jsonl_file_path( $type );
        // Build conditional GET headers.
        $conditional_headers = array(
            'Accept-Encoding' => 'identity',
        );
        if ( $have_local_file && $stored_etag ) {
            // Sanitize ETag header value (preserve quotes/W/ prefix but escape any dangerous characters).
            $conditional_headers['If-None-Match'] = sanitize_text_field( $stored_etag );
        }
        if ( $have_local_file && $stored_last_modified ) {
            // Sanitize Last-Modified header value.
            $conditional_headers['If-Modified-Since'] = sanitize_text_field( $stored_last_modified );
        }
        // Prepare request arguments.
        $request_url = esc_url_raw( $url . '.gz' );
        $args = array(
            'headers'     => $conditional_headers,
            'timeout'     => 60,
            'sslverify'   => true,
            'decompress'  => false,
            'redirection' => 3,
        );
        // Make conditional GET request (use wp_remote_get to allow custom headers).
        $response = wp_remote_get( $request_url, $args );
        $current_time = time();
        $result_info = array(
            'success'            => false,
            'status_code'        => 0,
            'conditional_sent'   => isset( $conditional_headers['If-None-Match'] ) || isset( $conditional_headers['If-Modified-Since'] ),
            'etag_sent'          => !empty( $stored_etag ),
            'last_modified_sent' => !empty( $stored_last_modified ),
            'bytes_downloaded'   => 0,
            'gzip_detected'      => false,
            'decode_succeeded'   => false,
            'file_written'       => false,
        );
        // Handle network errors.
        if ( is_wp_error( $response ) ) {
            $error_message = $response->get_error_message();
            // Don't overwrite file, don't clear validators, record error.
            if ( $validators ) {
                self::save_file_validators(
                    $type,
                    ( $stored_etag ? $stored_etag : '' ),
                    ( $stored_last_modified ? $stored_last_modified : '' ),
                    $current_time,
                    ( !empty( $validators['last_success_ts'] ) ? $validators['last_success_ts'] : 0 ),
                    $error_message
                );
            } else {
                self::save_file_validators(
                    $type,
                    '',
                    '',
                    $current_time,
                    0,
                    $error_message
                );
            }
            return false;
        }
        // Get response code and headers.
        $response_code = wp_remote_retrieve_response_code( $response );
        $headers = wp_remote_retrieve_headers( $response );
        $result_info['status_code'] = $response_code;
        // Handle 304 Not Modified.
        if ( 304 === $response_code && !self::resolve_vuln_jsonl_file_path( $type ) ) {
            unset($args['headers']['If-None-Match'], $args['headers']['If-Modified-Since']);
            $response = wp_remote_get( $request_url, $args );
            $response_code = ( is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response ) );
            $headers = ( is_wp_error( $response ) ? array() : wp_remote_retrieve_headers( $response ) );
            $result_info['status_code'] = $response_code;
        }
        if ( 304 === $response_code ) {
            if ( !self::resolve_vuln_jsonl_file_path( $type ) ) {
                return false;
            }
            // No body processing needed, don't update file content; update validators and touch file so "Last Updated" UI reflects check time.
            if ( $validators ) {
                self::save_file_validators(
                    $type,
                    ( $stored_etag ? $stored_etag : '' ),
                    ( $stored_last_modified ? $stored_last_modified : '' ),
                    $current_time,
                    ( !empty( $validators['last_success_ts'] ) ? $validators['last_success_ts'] : 0 ),
                    ''
                );
            } else {
                self::save_file_validators(
                    $type,
                    '',
                    '',
                    $current_time,
                    0,
                    ''
                );
            }
            // Touch local vuln DB file so get_vulnerabilities_last_modified() shows a recent "Last Updated".
            require_once ABSPATH . 'wp-admin/includes/file.php';
            global $wp_filesystem;
            if ( !empty( $wp_filesystem ) || WP_Filesystem() ) {
                $file_path = self::resolve_vuln_jsonl_file_path( $type );
                if ( $file_path && $wp_filesystem->exists( $file_path ) ) {
                    $wp_filesystem->touch( $file_path );
                }
            }
            $result_info['success'] = true;
            return $result_info;
        }
        // Handle 200 OK.
        if ( 200 === $response_code ) {
            $body = wp_remote_retrieve_body( $response );
            $content_length = ( isset( $headers['content-length'] ) ? (int) $headers['content-length'] : strlen( $body ) );
            $result_info['bytes_downloaded'] = $content_length;
            $received_etag = ( isset( $headers['etag'] ) ? sanitize_text_field( $headers['etag'] ) : '' );
            $received_last_modified = ( isset( $headers['last-modified'] ) ? sanitize_text_field( $headers['last-modified'] ) : '' );
            $result_info['gzip_detected'] = self::is_gzip_payload( $body );
            $decoded_content = self::normalize_vuln_feed_body( $body );
            if ( '' === $decoded_content ) {
                $plain_response = wp_remote_get( esc_url_raw( $url ), array(
                    'headers'     => array(
                        'Accept-Encoding' => 'identity',
                    ),
                    'timeout'     => 30,
                    'sslverify'   => true,
                    'decompress'  => false,
                    'redirection' => 3,
                ) );
                if ( !is_wp_error( $plain_response ) && 200 === (int) wp_remote_retrieve_response_code( $plain_response ) ) {
                    $plain_body = wp_remote_retrieve_body( $plain_response );
                    $decoded_content = self::normalize_vuln_feed_body( $plain_body );
                    $result_info['bytes_downloaded'] = strlen( $plain_body );
                    $result_info['gzip_detected'] = self::is_gzip_payload( $plain_body );
                    $plain_headers = wp_remote_retrieve_headers( $plain_response );
                    if ( isset( $plain_headers['etag'] ) ) {
                        $received_etag = sanitize_text_field( $plain_headers['etag'] );
                    }
                    if ( isset( $plain_headers['last-modified'] ) ) {
                        $received_last_modified = sanitize_text_field( $plain_headers['last-modified'] );
                    }
                }
            }
            $result_info['decode_succeeded'] = '' !== $decoded_content;
            // Sanity check: ensure decoded content is valid JSONL.
            if ( !self::is_likely_jsonl( $decoded_content ) ) {
                $error_msg = sprintf( 
                    /* translators: %s: Vulnerability type */
                    __( 'Downloaded %s vulnerability file does not appear to be valid JSONL.', 'security-ninja' ),
                    sanitize_text_field( $type )
                 );
                if ( $validators ) {
                    self::save_file_validators(
                        $type,
                        ( $stored_etag ? $stored_etag : '' ),
                        ( $stored_last_modified ? $stored_last_modified : '' ),
                        $current_time,
                        ( !empty( $validators['last_success_ts'] ) ? $validators['last_success_ts'] : 0 ),
                        $error_msg
                    );
                } else {
                    self::save_file_validators(
                        $type,
                        '',
                        '',
                        $current_time,
                        0,
                        $error_msg
                    );
                }
                return false;
            }
            // Re-compress and store gzipped on disk so host malware scanners do not
            // false-positive on plaintext vulnerability descriptions (e.g. wp-config).
            if ( !function_exists( 'gzencode' ) ) {
                $error_msg = sprintf( 
                    /* translators: %s: Vulnerability type */
                    __( 'Failed to compress %s vulnerability file (gzencode unavailable).', 'security-ninja' ),
                    sanitize_text_field( $type )
                 );
                if ( $validators ) {
                    self::save_file_validators(
                        $type,
                        ( $stored_etag ? $stored_etag : '' ),
                        ( $stored_last_modified ? $stored_last_modified : '' ),
                        $current_time,
                        ( !empty( $validators['last_success_ts'] ) ? $validators['last_success_ts'] : 0 ),
                        $error_msg
                    );
                } else {
                    self::save_file_validators(
                        $type,
                        '',
                        '',
                        $current_time,
                        0,
                        $error_msg
                    );
                }
                return false;
            }
            $gzipped_content = gzencode( $decoded_content, 9 );
            if ( false === $gzipped_content || '' === $gzipped_content ) {
                $error_msg = sprintf( 
                    /* translators: %s: Vulnerability type */
                    __( 'Failed to compress %s vulnerability file.', 'security-ninja' ),
                    sanitize_text_field( $type )
                 );
                if ( $validators ) {
                    self::save_file_validators(
                        $type,
                        ( $stored_etag ? $stored_etag : '' ),
                        ( $stored_last_modified ? $stored_last_modified : '' ),
                        $current_time,
                        ( !empty( $validators['last_success_ts'] ) ? $validators['last_success_ts'] : 0 ),
                        $error_msg
                    );
                } else {
                    self::save_file_validators(
                        $type,
                        '',
                        '',
                        $current_time,
                        0,
                        $error_msg
                    );
                }
                return false;
            }
            // Atomic write of gzipped file.
            $write_result = self::get_file_and_save( $gzipped_content, "{$type}_vulns.jsonl.gz", true );
            if ( $write_result ) {
                $result_info['file_written'] = true;
                $result_info['success'] = true;
                // Only remove pre-5.294 plaintext JSONL after a gzip file is
                // actually readable. Never leave an older site with no list.
                $gzip_ready = false;
                foreach ( self::get_vuln_candidate_paths( $type ) as $candidate_path ) {
                    if ( !$candidate_path || !preg_match( '/\\.gz$/i', $candidate_path ) ) {
                        continue;
                    }
                    if ( is_file( $candidate_path ) && is_readable( $candidate_path ) ) {
                        $gzip_ready = true;
                        break;
                    }
                }
                if ( $gzip_ready ) {
                    $legacy_path = self::get_vuln_legacy_jsonl_file_path( $type );
                    if ( $legacy_path && file_exists( $legacy_path ) ) {
                        wp_delete_file( $legacy_path );
                    }
                }
                // Only if write succeeds: update validators and last_success_ts.
                self::save_file_validators(
                    $type,
                    $received_etag,
                    $received_last_modified,
                    $current_time,
                    $current_time,
                    ''
                );
            } else {
                // Write failed - don't update validators.
                $error_msg = sprintf( 
                    /* translators: %s: Vulnerability type */
                    __( 'Failed to save %s vulnerability file.', 'security-ninja' ),
                    $type
                 );
                if ( $validators ) {
                    self::save_file_validators(
                        $type,
                        ( $stored_etag ? $stored_etag : '' ),
                        ( $stored_last_modified ? $stored_last_modified : '' ),
                        $current_time,
                        ( !empty( $validators['last_success_ts'] ) ? $validators['last_success_ts'] : 0 ),
                        $error_msg
                    );
                } else {
                    self::save_file_validators(
                        $type,
                        '',
                        '',
                        $current_time,
                        0,
                        $error_msg
                    );
                }
                return false;
            }
            return $result_info;
        }
        // Handle other HTTP status codes (4xx/5xx).
        $error_msg = sprintf( 
            /* translators: %1$s: Vulnerability type, %2$d: HTTP status code */
            __( 'HTTP error %2$d downloading %1$s vulnerabilities.', 'security-ninja' ),
            sanitize_text_field( $type ),
            absint( $response_code )
         );
        // Don't overwrite file, don't clear validators, record error with status code.
        if ( $validators ) {
            self::save_file_validators(
                $type,
                ( $stored_etag ? $stored_etag : '' ),
                ( $stored_last_modified ? $stored_last_modified : '' ),
                $current_time,
                ( !empty( $validators['last_success_ts'] ) ? $validators['last_success_ts'] : 0 ),
                $error_msg
            );
        } else {
            self::save_file_validators(
                $type,
                '',
                '',
                $current_time,
                0,
                $error_msg
            );
        }
        return false;
    }

    /**
     * Function to recursively create directories
     *
     * @author  Lars Koudal
     * @author  Unknown
     * @since   v0.0.1
     * @version v1.0.0  Thursday, October 12th, 2023.
     * @version v1.0.1  Monday, April 1st, 2024.
     * @param   mixed   $dir
     * @param   mixed   $wp_filesystem
     * @param   mixed   $mode           Default: FS_CHMOD_DIR
     * @return  boolean
     */
    public static function recursive_mkdir( $dir, $wp_filesystem, $mode = FS_CHMOD_DIR ) {
        $dir = rtrim( str_replace( '\\', '/', $dir ), '/' );
        if ( $wp_filesystem->is_dir( $dir ) ) {
            return true;
            // Directory already exists
        }
        $parent_dir = dirname( $dir );
        if ( !$wp_filesystem->is_dir( $parent_dir ) ) {
            // Recursively try to create the parent directory
            if ( !self::recursive_mkdir( $parent_dir, $wp_filesystem, $mode ) ) {
                return false;
                // Failed to create parent directory
            }
        }
        // Now create the directory since parent exists
        if ( !$wp_filesystem->mkdir( $dir, $mode ) ) {
            return false;
            // Failed to make directory
        }
        return true;
    }

    /**
     * Function to read the content of the file.
     *
     * @author  Lars Koudal
     * @author  Unknown
     * @since   v5.160
     * @version v1.0.0  Tuesday, July 25th, 2023.
     * @version v1.0.1  Monday, April 1st, 2024.
     * @version v1.0.2  Sunday, August 2nd, 2026. Prefer gzipped local DB files.
     * @param   bool $bypass_cache If true, read from disk and refresh the per-request cache (e.g. after updating files).
     * @return  mixed Object with plugins, themes, WordPress arrays, or false on failure.
     */
    public static function load_vulnerabilities( $bypass_cache = false ) {
        static $cached = null;
        if ( !$bypass_cache && null !== $cached ) {
            return $cached;
        }
        $data = array(
            'wordpress' => array(),
            'plugins'   => array(),
            'themes'    => array(),
        );
        foreach ( $data as $type => &$data_for_type ) {
            $file_path = self::resolve_vuln_jsonl_file_path( $type );
            if ( !$file_path ) {
                continue;
            }
            foreach ( self::stream_jsonl_records( $file_path ) as $decoded_line ) {
                $data_for_type[] = $decoded_line;
            }
        }
        $cached = (object) $data;
        return $cached;
    }

    /**
     * Ensure the vulnerability JSONL directory exists and is writable.
     *
     * @since   v5.265
     * @return  bool True if directory exists and is writable, false otherwise.
     */
    private static function ensure_vulns_directory() {
        $upload_dir = wp_upload_dir();
        if ( empty( $upload_dir['basedir'] ) ) {
            return false;
        }
        $sn_dir = trailingslashit( $upload_dir['basedir'] ) . 'security-ninja/vulns/';
        require_once ABSPATH . 'wp-admin/includes/file.php';
        global $wp_filesystem;
        if ( empty( $wp_filesystem ) && !WP_Filesystem() ) {
            return false;
        }
        if ( !$wp_filesystem->is_dir( $sn_dir ) ) {
            wp_mkdir_p( $sn_dir );
            if ( $wp_filesystem->is_dir( $sn_dir ) ) {
                $wp_filesystem->chmod( $sn_dir, 0755 );
                $htaccess_content = "deny from all\n";
                $wp_filesystem->put_contents( $sn_dir . '.htaccess', $htaccess_content, FS_CHMOD_FILE );
            }
        }
        return $wp_filesystem->is_dir( $sn_dir ) && $wp_filesystem->is_writable( $sn_dir );
    }

    /**
     * Get canonical local path to a gzipped vulnerability JSONL file in uploads.
     *
     * @since   v5.263
     * @param   string $type File type: 'plugins', 'themes', or 'WordPress'.
     * @return  string|false Local file path on success, false on invalid type.
     */
    private static function get_vuln_jsonl_file_path( $type ) {
        $type = sanitize_key( $type );
        $filenames = array(
            'plugins'   => 'plugins_vulns.jsonl.gz',
            'themes'    => 'themes_vulns.jsonl.gz',
            'wordpress' => 'wordpress_vulns.jsonl.gz',
        );
        if ( !isset( $filenames[$type] ) ) {
            return false;
        }
        $upload_dir = wp_upload_dir();
        if ( empty( $upload_dir['basedir'] ) ) {
            return false;
        }
        return trailingslashit( $upload_dir['basedir'] ) . 'security-ninja/vulns/' . $filenames[$type];
    }

    /**
     * Get legacy plaintext local path to a vulnerability JSONL file in uploads.
     *
     * Kept for migration fallback until the next successful gzipped download.
     *
     * @since   v5.294
     * @param   string $type File type: 'plugins', 'themes', or 'WordPress'.
     * @return  string|false Local file path on success, false on invalid type.
     */
    private static function get_vuln_legacy_jsonl_file_path( $type ) {
        $type = sanitize_key( $type );
        $filenames = array(
            'plugins'   => 'plugins_vulns.jsonl',
            'themes'    => 'themes_vulns.jsonl',
            'wordpress' => 'wordpress_vulns.jsonl',
        );
        if ( !isset( $filenames[$type] ) ) {
            return false;
        }
        $upload_dir = wp_upload_dir();
        if ( empty( $upload_dir['basedir'] ) ) {
            return false;
        }
        return trailingslashit( $upload_dir['basedir'] ) . 'security-ninja/vulns/' . $filenames[$type];
    }

    /**
     * Local filenames that may exist for a vuln type.
     *
     * 5.294+ used sanitize_file_name() which saved *.jsonl_.gz. Sites that have
     * not re-downloaded yet still have that name. Canonical is *.jsonl.gz.
     *
     * @param string $type File type: 'plugins', 'themes', or 'WordPress'.
     * @return string[] Absolute paths, preferred first.
     */
    private static function get_vuln_candidate_paths( $type ) {
        $canonical = self::get_vuln_jsonl_file_path( $type );
        if ( !$canonical ) {
            return array();
        }
        $paths = array($canonical);
        $mangled = preg_replace( '/\\.jsonl\\.gz$/', '.jsonl_.gz', $canonical );
        if ( is_string( $mangled ) && $mangled !== $canonical ) {
            $paths[] = $mangled;
        }
        $legacy = self::get_vuln_legacy_jsonl_file_path( $type );
        if ( $legacy ) {
            $paths[] = $legacy;
        }
        return $paths;
    }

    /**
     * Resolve the readable local vulnerability DB path.
     *
     * Accepts canonical gzip, the sanitize_file_name() *.jsonl_.gz name from
     * 5.294+, and legacy plaintext. Does not require gzopen().
     *
     * @since   v5.294
     * @param   string $type File type: 'plugins', 'themes', or 'WordPress'.
     * @return  string|false Absolute path if a readable file exists, false otherwise.
     */
    private static function resolve_vuln_jsonl_file_path( $type ) {
        $paths = self::get_vuln_candidate_paths( $type );
        $canonical = ( isset( $paths[0] ) ? $paths[0] : '' );
        foreach ( $paths as $path ) {
            if ( !$path || !is_file( $path ) || !is_readable( $path ) ) {
                continue;
            }
            if ( $canonical && $path !== $canonical && !is_file( $canonical ) ) {
                if ( @rename( $path, $canonical ) && is_file( $canonical ) && is_readable( $canonical ) ) {
                    // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.rename_rename -- Recover mangled vuln DB filename.
                    return $canonical;
                }
            }
            return $path;
        }
        return false;
    }

    /**
     * Check that a local vuln DB file yields at least N valid JSONL records (streaming).
     *
     * Stops after the first matching record for min_records=1. Safe across corrupt gzip.
     *
     * @since   v5.294
     * @param   string $file_path   Absolute local file path.
     * @param   int    $min_records Minimum valid records required.
     * @return  bool
     */
    private static function vuln_file_has_valid_records( $file_path, $min_records = 1 ) {
        $min_records = max( 1, (int) $min_records );
        if ( empty( $file_path ) || !is_string( $file_path ) ) {
            return false;
        }
        if ( !is_file( $file_path ) || !is_readable( $file_path ) ) {
            return false;
        }
        try {
            $count = 0;
            foreach ( self::stream_jsonl_records( $file_path ) as $record ) {
                ++$count;
                if ( $count >= $min_records ) {
                    return true;
                }
            }
        } catch ( \Throwable $e ) {
            unset($e);
            return false;
        }
        return false;
    }

    /**
     * Schedule a throttled vulnerability DB repair download.
     *
     * @since   v5.294
     * @param   string $reason Optional reason for premium event log.
     * @return  void
     */
    private static function schedule_vuln_db_repair( $reason = '' ) {
        if ( wp_next_scheduled( 'secnin_update_vuln_list' ) ) {
            return;
        }
        if ( get_transient( 'secnin_vuln_db_repair' ) ) {
            return;
        }
        set_transient( 'secnin_vuln_db_repair', 1, 30 * MINUTE_IN_SECONDS );
        wp_schedule_single_event( time(), 'secnin_update_vuln_list' );
    }

    /**
     * Ensure a local vulnerability DB file exists and is parseable.
     *
     * Missing files or non-trivial corrupt files trigger a throttled re-download.
     * Corrupt gzip is removed so legacy plaintext can be resolved on the next check.
     *
     * @since   v5.294
     * @param   string $type File type: 'plugins', 'themes', or 'WordPress'.
     * @return  bool True when a usable local file is available.
     */
    private static function ensure_vuln_db_usable( $type ) {
        $path = self::resolve_vuln_jsonl_file_path( $type );
        if ( !$path ) {
            self::schedule_vuln_db_repair( sprintf( 
                /* translators: %s: Vulnerability type */
                __( 'Vulnerability database file missing for %s; scheduled repair download.', 'security-ninja' ),
                sanitize_text_field( $type )
             ) );
            return false;
        }
        $file_size = @filesize( $path );
        // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- filesize can warn on transient FS races.
        if ( false !== $file_size && $file_size >= 64 && !self::vuln_file_has_valid_records( $path, 1 ) ) {
            wp_delete_file( $path );
            $error_msg = sprintf( 
                /* translators: %s: Vulnerability type */
                __( 'Local %s vulnerability database file was unreadable or corrupt.', 'security-ninja' ),
                sanitize_text_field( $type )
             );
            $validators = self::get_file_validators( $type );
            if ( $validators ) {
                self::save_file_validators(
                    $type,
                    ( !empty( $validators['stored_etag'] ) ? $validators['stored_etag'] : '' ),
                    ( !empty( $validators['stored_last_modified'] ) ? $validators['stored_last_modified'] : '' ),
                    time(),
                    ( !empty( $validators['last_success_ts'] ) ? (int) $validators['last_success_ts'] : 0 ),
                    $error_msg
                );
            } else {
                self::save_file_validators(
                    $type,
                    '',
                    '',
                    time(),
                    0,
                    $error_msg
                );
            }
            // After removing corrupt gzip, usable legacy plaintext may remain.
            $fallback = self::resolve_vuln_jsonl_file_path( $type );
            if ( $fallback && self::vuln_file_has_valid_records( $fallback, 1 ) ) {
                return true;
            }
            self::schedule_vuln_db_repair( $error_msg );
            return false;
        }
        return true;
    }

    /**
     * Stream vulnerability JSONL records line-by-line.
     *
     * Avoids loading large files into memory. Intended for local files in the uploads directory.
     * Supports gzipped (*.jsonl.gz) and legacy plaintext (*.jsonl) files.
     * Yields nothing if the file path is invalid, the file is missing, or the file is not readable.
     *
     * @since   v5.263
     * @param   string $file_path Absolute local file path.
     * @return  \Generator Yields each decoded JSON object as an array.
     */
    private static function stream_jsonl_records( $file_path ) {
        if ( empty( $file_path ) || !is_string( $file_path ) ) {
            return;
        }
        if ( !is_file( $file_path ) || !is_readable( $file_path ) ) {
            return;
        }
        $is_gzip = false;
        $peek = fopen( $file_path, 'rb' );
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Peek gzip magic; extension may be .gz.tmp.
        if ( false !== $peek ) {
            $magic = fread( $peek, 2 );
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
            fclose( $peek );
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            $is_gzip = self::is_gzip_payload( ( is_string( $magic ) ? $magic : '' ) );
        }
        if ( $is_gzip ) {
            if ( function_exists( 'gzopen' ) ) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming gzipped local uploads JSONL; WP_Filesystem has no line iterator.
                $handle = gzopen( $file_path, 'rb' );
                if ( false !== $handle ) {
                    try {
                        while ( ($line = gzgets( $handle )) !== false ) {
                            $line = trim( $line );
                            if ( '' === $line ) {
                                continue;
                            }
                            $decoded = json_decode( $line, true );
                            if ( is_array( $decoded ) ) {
                                (yield $decoded);
                            }
                        }
                    } finally {
                        gzclose( $handle );
                    }
                    return;
                }
            }
            if ( !function_exists( 'gzdecode' ) ) {
                return;
            }
            $decoded_file = gzdecode( (string) file_get_contents( $file_path ) );
            if ( !is_string( $decoded_file ) || '' === $decoded_file ) {
                return;
            }
            foreach ( preg_split( '/\\r\\n|\\n|\\r/', $decoded_file ) as $line ) {
                $line = trim( $line );
                if ( '' === $line ) {
                    continue;
                }
                $decoded = json_decode( $line, true );
                if ( is_array( $decoded ) ) {
                    (yield $decoded);
                }
            }
            return;
        }
        $handle = fopen( $file_path, 'rb' );
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming local uploads JSONL; WP_Filesystem has no line iterator.
        if ( false === $handle ) {
            return;
        }
        try {
            while ( ($line = fgets( $handle )) !== false ) {
                $line = trim( $line );
                if ( '' === $line ) {
                    continue;
                }
                $decoded = json_decode( $line, true );
                if ( is_array( $decoded ) ) {
                    (yield $decoded);
                }
            }
        } finally {
            if ( is_resource( $handle ) ) {
                fclose( $handle );
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            }
        }
    }

    /**
     * Count valid JSONL records in a file without loading it into memory.
     *
     * @param string $file_path Absolute local file path.
     * @return int
     */
    private static function count_jsonl_records( $file_path ) {
        $count = 0;
        try {
            foreach ( self::stream_jsonl_records( $file_path ) as $record ) {
                ++$count;
            }
        } catch ( \Throwable $e ) {
            return 0;
        }
        return $count;
    }

    /**
     * Stored vulnerability database record counts (non-autoload option).
     *
     * @return array{plugins:int,themes:int,WordPress:int}
     */
    private static function get_known_vuln_db_counts() {
        $counts = get_option( 'wf_sn_known_vuln_db_counts', false );
        if ( !is_array( $counts ) ) {
            return array(
                'plugins'   => 0,
                'themes'    => 0,
                'wordpress' => 0,
            );
        }
        return array(
            'plugins'   => ( isset( $counts['plugins'] ) ? (int) $counts['plugins'] : 0 ),
            'themes'    => ( isset( $counts['themes'] ) ? (int) $counts['themes'] : 0 ),
            'wordpress' => ( isset( $counts['wordpress'] ) ? (int) $counts['wordpress'] : 0 ),
        );
    }

    /**
     * Stream-count local JSONL files and persist counts (autoload=false).
     *
     * @return array{plugins:int,themes:int,WordPress:int}
     */
    private static function refresh_known_vuln_db_counts() {
        $counts = array(
            'plugins'   => 0,
            'themes'    => 0,
            'wordpress' => 0,
        );
        foreach ( array_keys( $counts ) as $type ) {
            $file_path = self::resolve_vuln_jsonl_file_path( $type );
            if ( $file_path ) {
                $counts[$type] = self::count_jsonl_records( $file_path );
            }
        }
        update_option( 'wf_sn_known_vuln_db_counts', $counts, false );
        return $counts;
    }

    /**
     * Cache TTL for site vulnerability scan results.
     *
     * @return int
     */
    private static function get_vulnerabilities_cache_expiry() {
        return 24 * HOUR_IN_SECONDS;
    }

    /**
     * Count vulnerabilities in a scan result array.
     *
     * @param mixed $vulnerabilities Scan result.
     * @return int
     */
    private static function count_vulnerabilities_in_result( $vulnerabilities ) {
        if ( !is_array( $vulnerabilities ) ) {
            return 0;
        }
        $total = 0;
        foreach ( array('plugins', 'themes', 'wordpress') as $type ) {
            if ( !empty( $vulnerabilities[$type] ) && is_array( $vulnerabilities[$type] ) ) {
                $total += count( $vulnerabilities[$type] );
            }
        }
        return $total;
    }

    /**
     * Persist scan results and a cheap badge count.
     *
     * @param array $found_vulnerabilities Scan results.
     * @param array $scan_summary          Scan summary stats.
     * @return void
     */
    private static function store_vulnerability_scan_results( $found_vulnerabilities, $scan_summary ) {
        if ( !is_array( $found_vulnerabilities ) ) {
            $found_vulnerabilities = array();
        }
        update_option( 'wf_sn_scan_summary', $scan_summary, false );
        update_option( 'wf_sn_vulnerabilities_cache', $found_vulnerabilities, false );
        update_option( 'wf_sn_vulnerabilities_cache_timestamp', time(), false );
        update_option( 'wf_sn_vuln_count', self::count_vulnerabilities_in_result( $found_vulnerabilities ), false );
    }

    /**
     * Read cached site vulnerability results without scanning.
     *
     * @param bool $allow_stale When true, return cached data even if expired.
     * @return array|false Cached results, or false when nothing is stored.
     */
    public static function get_cached_vulnerabilities( $allow_stale = false ) {
        $found_vulnerabilities = get_option( 'wf_sn_vulnerabilities_cache', false );
        $cache_timestamp = (int) get_option( 'wf_sn_vulnerabilities_cache_timestamp', 0 );
        if ( !is_array( $found_vulnerabilities ) ) {
            return false;
        }
        if ( $allow_stale ) {
            return $found_vulnerabilities;
        }
        if ( $cache_timestamp > 0 && time() - $cache_timestamp < self::get_vulnerabilities_cache_expiry() ) {
            return $found_vulnerabilities;
        }
        return false;
    }

    /**
     * Schedule a background vulnerability scan via WP-Cron (at most one pending).
     *
     * @return bool True when a new event was scheduled.
     */
    public static function schedule_vulnerability_scan() {
        if ( empty( self::$options['enable_vulns'] ) ) {
            return false;
        }
        if ( get_transient( 'secnin_vuln_scan_running' ) ) {
            return false;
        }
        if ( wp_next_scheduled( 'secnin_scan_vulnerabilities' ) ) {
            return false;
        }
        return (bool) wp_schedule_single_event( time(), 'secnin_scan_vulnerabilities' );
    }

    /**
     * Get the last modification time of vulnerability files.
     *
     * @since   v5.209
     * @version v1.0.1 Sunday, September 15th, 2024.
     * @access  public
     * @global  WP_Filesystem_Base $wp_filesystem WordPress filesystem subclass.
     * @return  array|false An array of last modified timestamps for each vulnerability type, or false on failure.
     */
    public static function get_vulnerabilities_last_modified() {
        $last_modified = array(
            'wordpress' => false,
            'plugins'   => false,
            'themes'    => false,
        );
        foreach ( $last_modified as $type => &$timestamp ) {
            $file_path = self::resolve_vuln_jsonl_file_path( $type );
            if ( $file_path ) {
                $mtime = filemtime( $file_path );
                if ( false !== $mtime ) {
                    $timestamp = $mtime;
                }
            }
        }
        return $last_modified;
    }

    /**
     * set_html_content_type.
     *
     * @author  Unknown
     * @since   v0.0.1
     * @version v1.0.0  Sunday, October 29th, 2023.
     * @return  mixed
     */
    public static function set_html_content_type() {
        return 'text/html';
    }

    /**
     * Updates the vulnerability list.
     * Creates the folder if necessary.
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @version v1.0.1  Sunday, September 4th, 2022.
     * @return  void
     */
    public static function update_vuln_list() {
        // No update if feature disabled
        self::get_options();
        if ( !isset( self::$options ) || !is_array( self::$options ) || !isset( self::$options['enable_vulns'] ) || !self::$options['enable_vulns'] ) {
            return false;
        }
        self::ensure_vulns_directory();
        $old_counts = self::get_known_vuln_db_counts();
        $oldcount = $old_counts['plugins'] + $old_counts['themes'] + $old_counts['wordpress'];
        $download_results = array();
        foreach ( self::get_api_urls() as $type => $url ) {
            // Use conditional GET to download file.
            $result = self::download_vuln_file_with_conditional_get( $type, $url );
            $download_results[$type] = $result;
        }
        // Log summary when all three types returned 304 (no updates needed).
        $all_304 = count( $download_results ) === 3;
        foreach ( $download_results as $result ) {
            if ( !is_array( $result ) || empty( $result['status_code'] ) || 304 !== (int) $result['status_code'] ) {
                $all_304 = false;
                break;
            }
        }
        // No file changes: keep stored counts; never load full JSONL for counting.
        // One-time backfill when option is missing but local files already exist.
        if ( $all_304 ) {
            if ( 0 === $oldcount ) {
                foreach ( array('plugins', 'themes', 'wordpress') as $type ) {
                    $path = self::resolve_vuln_jsonl_file_path( $type );
                    if ( $path && is_readable( $path ) && filesize( $path ) > 0 ) {
                        self::refresh_known_vuln_db_counts();
                        break;
                    }
                }
            }
            return;
        }
        // When the vulnerability database files changed, mark the site scan cache stale
        // and schedule a background rescan so admin pages keep last known results until cron finishes.
        update_option( 'wf_sn_vulnerabilities_cache_timestamp', 0, false );
        self::schedule_vulnerability_scan();
        $new_counts = self::refresh_known_vuln_db_counts();
        $newcount = $new_counts['plugins'] + $new_counts['themes'] + $new_counts['wordpress'];
        if ( $oldcount && $newcount ) {
            $diff = $newcount - $oldcount;
            if ( 0 === $oldcount ) {
                $diff = 1;
                // Just in case the difference was 0
            }
            if ( 0 < $diff ) {
                $message = '';
                if ( $oldcount > 0 && $diff > 0 ) {
                    // Translators: How many newly tracked known vulnerabilities were added to the database.
                    $diff_text = sprintf( _n(
                        'Now tracking %s more known vulnerability.',
                        'Now tracking %s more known vulnerabilities.',
                        $diff,
                        'security-ninja'
                    ), number_format_i18n( $diff ) );
                } else {
                    $diff_text = __( 'No new known vulnerabilities found.', 'security-ninja' );
                }
                // Base message
                $message = esc_html( $diff_text );
                $message .= ' ' . sprintf( 
                    // Translators: Total number of known vulnerabilities in the local database.
                    esc_html__( 'Database total: %1$s. Keep your plugins and themes updated.', 'security-ninja' ),
                    esc_html( number_format_i18n( $newcount ) )
                 );
                update_option( 'wf_sn_vu_vulns_notice', $message, false );
            }
        }
    }

    /**
     * send_vulnerability_email.
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Tuesday, May 28th, 2024.
     * @param   mixed   $vulns
     * @return  void
     */
    public static function send_vulnerability_email( $vulns ) {
        if ( !$vulns ) {
            return;
        }
        // Ready to send email
        $email_notice_recipient = self::$options['email_notice_recipient'];
        $recipients = array_filter( array_map( 'trim', explode( ',', (string) $email_notice_recipient ) ), 'is_email' );
        if ( empty( $recipients ) ) {
            return;
        }
        $message_content_html = '';
        $message_content_html .= '<p>' . sprintf( 
            // translators: %1$s is the site name
            esc_html__( 'Security Ninja has detected vulnerabilities on your website, %1$s.', 'security-ninja' ),
            wp_specialchars_decode( get_option( 'blogname' ), ENT_QUOTES )
         ) . '</p>';
        if ( isset( $vulns['plugins'] ) ) {
            foreach ( $vulns['plugins'] as $vu ) {
                $message_content_html .= '<p><strong>' . esc_html__( 'Plugin', 'security-ninja' ) . ':</strong> ' . esc_html( $vu['name'] ) . '<br>';
                $message_content_html .= '<em>' . esc_html( $vu['desc'] ) . '</em><br>';
                if ( $vu['CVE_ID'] ) {
                    $message_content_html .= 'ID: ' . esc_html( $vu['CVE_ID'] ) . '<br>';
                }
                $message_content_html .= '</p>';
            }
        }
        if ( isset( $vulns['themes'] ) ) {
            foreach ( $vulns['themes'] as $vu ) {
                $message_content_html .= '<p><strong>' . esc_html__( 'Theme', 'security-ninja' ) . ':</strong> ' . esc_html( $vu['name'] ) . '<br>';
                $message_content_html .= esc_html( $vu['desc'] ) . '<br>';
                if ( $vu['CVE_ID'] ) {
                    $message_content_html .= 'ID: ' . esc_html( $vu['CVE_ID'] ) . '<br>';
                }
                $message_content_html .= '</p>';
            }
        }
        $message_content_html .= '<p>' . esc_html__( 'View all vulnerabilities:', 'security-ninja' ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=wf-sn#sn_vuln' ) ) . '" target="_blank">' . esc_html__( 'here', 'security-ninja' ) . '</a></p>';
        $message_content_html .= '<p>' . esc_html__( 'You are receiving this email because you have activated email warnings for the vulnerability scanner.', 'security-ninja' ) . '</p>';
        $message_content_html .= '<hr>';
        $url = Utils::generate_sn_web_link( 'email_vuln_footer', '/' );
        $message_content_html .= '<p>' . esc_html__( 'Thank you for using WP Security Ninja', 'security-ninja' ) . ' - <a href="' . esc_url( $url ) . '" target="_blank">' . esc_html__( 'WP Security Ninja', 'security-ninja' ) . '</a></p>';
        // Additional security advice
        $message_content_html .= '<p>' . esc_html__( 'For enhanced security, please ensure that all your plugins, themes, and WordPress itself are always up-to-date. Regular updates help protect your website from known vulnerabilities.', 'security-ninja' ) . '</p>';
        // Free installs (and premium code without an active license) get a single upgrade link.
        // Active Pro licenses skip it. The premium if is stripped from the free build.
        $show_upgrade_link = true;
        if ( $show_upgrade_link ) {
            $campaign_html = Wf_Sn_Campaigns::email_paragraph();
            if ( '' !== $campaign_html ) {
                $message_content_html .= $campaign_html;
            } else {
                $upgrade_url = Utils::generate_sn_web_link( 'email_vuln_upgrade', '/upgrade/', array(
                    'utm_medium' => 'email',
                ) );
                $message_content_html .= '<p><a href="' . esc_url( $upgrade_url ) . '" target="_blank" rel="noopener">' . esc_html__( 'Upgrade to Pro', 'security-ninja' ) . '</a> ' . esc_html__( 'for a firewall, malware scanning, and automatic fixes.', 'security-ninja' ) . '</p>';
            }
        }
        $site_url = site_url();
        $parsed_url = wp_parse_url( $site_url );
        $domain = ( isset( $parsed_url['host'] ) ? $parsed_url['host'] : '' );
        $subject = esc_html__( 'Vulnerabilities detected on', 'security-ninja' ) . ' ' . $domain;
        $headers = array('Content-Type: text/html; charset=UTF-8');
        add_filter( 'wp_mail_content_type', array(__CLASS__, 'set_html_content_type') );
        $email_sent = false;
        foreach ( $recipients as $recipient ) {
            $sendresult = wp_mail(
                $recipient,
                $subject,
                $message_content_html,
                $headers
            );
            if ( !$sendresult ) {
                // Log the event that the email was not sent
                $last_error = error_get_last();
                $error_message = ( isset( $last_error['message'] ) ? $last_error['message'] : __( 'Unknown error', 'security-ninja' ) );
                Wf_Sn_El_Modules::log_event( 'security_ninja', 'vulnerabilities', sprintf( 
                    /* translators: 1: recipient email, 2: error message */
                    __( 'Email not sent to %1$s. Error: %2$s', 'security-ninja' ),
                    esc_html( $recipient ),
                    esc_html( $error_message )
                 ) );
            } else {
                $email_sent = true;
                Wf_Sn_El_Modules::log_event( 'security_ninja', 'vulnerabilities', sprintf( 
                    /* translators: %s: recipient email address */
                    __( 'Vulnerabilities detected - Email warning sent to %s', 'security-ninja' ),
                    esc_html( $recipient )
                 ) );
            }
        }
        remove_filter( 'wp_mail_content_type', array(__CLASS__, 'set_html_content_type') );
        if ( $email_sent ) {
            self::record_vulnerability_email_sent( $vulns );
        }
    }

    /**
     * Check if an array is a multidimensional array.
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @param   mixed   $x
     * @return  boolean
     */
    public static function is_multi_array( $x ) {
        if ( count( array_filter( $x, 'is_array' ) ) > 0 ) {
            return true;
        }
        return false;
    }

    /**
     * object_to_array.
     * Ref: https://stackoverflow.com/questions/4345554/convert-a-php-object-to-an-associative-array
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Thursday, July 22nd, 2021.
     * @param   mixed   $data
     * @return  mixed
     */
    public static function object_to_array( $data ) {
        if ( is_array( $data ) || is_object( $data ) ) {
            $result = array();
            foreach ( $data as $key => $value ) {
                $result[$key] = ( is_array( $data ) || is_object( $data ) ? self::object_to_array( $value ) : $value );
            }
            return $result;
        }
        return $data;
    }

    /**
     * Return known site vulnerabilities (plugins, themes, WordPress).
     *
     * Default behavior is cache-only so admin hot paths never load the JSONL database.
     * Pass array( 'force' => true ) to run a scan immediately (manual scan, daily email cron).
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @version v1.0.1  Friday, May 13th, 2022.
     * @version v1.0.2  Tuesday, July 28th, 2026. Cache-only by default; force for explicit scans.
     * @version v1.0.3  Tuesday, September 8th, 2026. Optional respect_lock for email path.
     * @param   array $args {
     *     Optional. Arguments.
     *     @type bool $force        When true, run a scan now instead of reading cache.
     *     @type bool $respect_lock When true with force, do not clear a running lock.
     *                              Returns false if the lock is held (skip signal for email).
     * }
     * @return  array|false
     */
    public static function return_vulnerabilities( $args = array() ) {
        $force = false;
        $respect_lock = false;
        if ( is_array( $args ) ) {
            if ( !empty( $args['force'] ) ) {
                $force = true;
            }
            if ( !empty( $args['respect_lock'] ) ) {
                $respect_lock = true;
            }
        }
        if ( $force ) {
            if ( $respect_lock ) {
                if ( get_transient( 'secnin_vuln_scan_running' ) ) {
                    return false;
                }
                return self::run_vulnerability_scan();
            }
            // Manual AJAX and other force paths may clear a stuck lock and run now.
            delete_transient( 'secnin_vuln_scan_running' );
            return self::run_vulnerability_scan();
        }
        $cached = self::get_cached_vulnerabilities( false );
        if ( is_array( $cached ) ) {
            return $cached;
        }
        // Cache missing or expired: never scan in this request; schedule background work.
        self::schedule_vulnerability_scan();
        $stale = self::get_cached_vulnerabilities( true );
        if ( is_array( $stale ) ) {
            return $stale;
        }
        return array();
    }

    /**
     * Run a full site vulnerability scan and persist results.
     *
     * Intended for WP-Cron, manual AJAX, and other explicit force paths — not admin_menu.
     *
     * @return array|false
     */
    public static function run_vulnerability_scan() {
        if ( empty( self::$options['enable_vulns'] ) ) {
            return array();
        }
        if ( get_transient( 'secnin_vuln_scan_running' ) ) {
            $cached = self::get_cached_vulnerabilities( true );
            return ( is_array( $cached ) ? $cached : array() );
        }
        set_transient( 'secnin_vuln_scan_running', 1, 5 * MINUTE_IN_SECONDS );
        try {
            global $wp_version;
            $found_vulnerabilities = array();
            $scan_summary = array(
                'plugins'                     => array(),
                'themes'                      => array(),
                'wordpress'                   => array(),
                'total_vulnerabilities_found' => 0,
            );
            self::ensure_vulns_directory();
            // Ensure vulnerability files exist and are parseable (first run / missing / corrupt).
            $needs_update = false;
            foreach ( array('plugins', 'themes', 'wordpress') as $type ) {
                if ( !self::ensure_vuln_db_usable( $type ) ) {
                    $needs_update = true;
                    break;
                }
            }
            if ( $needs_update ) {
                self::update_vuln_list();
            }
            if ( !function_exists( 'get_plugins' ) ) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }
            // Refresh install lists without wiping WordPress.org update caches (false = keep update_*).
            wp_clean_plugins_cache( false );
            wp_clean_themes_cache( false );
            $installed_plugins = get_plugins();
            // Use memory-efficient plugin vulnerability checking
            if ( $installed_plugins ) {
                try {
                    $plugin_scan_result = self::check_plugin_vulnerabilities_memory_efficient( $installed_plugins );
                    if ( !empty( $plugin_scan_result['vulnerabilities'] ) ) {
                        $found_vulnerabilities['plugins'] = $plugin_scan_result['vulnerabilities'];
                        $scan_summary['plugins'] = $plugin_scan_result['stats'] ?? array();
                        $scan_summary['total_vulnerabilities_found'] += $plugin_scan_result['stats']['vulnerabilities_found'] ?? 0;
                    } else {
                        $scan_summary['plugins'] = $plugin_scan_result['stats'] ?? array();
                    }
                } catch ( \Exception $e ) {
                    // Use original method as fallback
                    $vulns = self::load_vulnerabilities();
                    if ( !$vulns ) {
                        self::update_vuln_list();
                        $vulns = self::load_vulnerabilities();
                    }
                    if ( $vulns && isset( $vulns->plugins ) ) {
                        $vuln_plugin_arr = self::object_to_array( $vulns->plugins );
                        $plugin_vulnerabilities = self::check_plugin_vulnerabilities_legacy( $installed_plugins, $vuln_plugin_arr );
                        if ( !empty( $plugin_vulnerabilities ) ) {
                            $found_vulnerabilities['plugins'] = $plugin_vulnerabilities;
                            $scan_summary['total_vulnerabilities_found'] += count( $plugin_vulnerabilities );
                        }
                    }
                }
            }
            // Memory-efficient theme vulnerability checking
            $all_themes = wp_get_themes();
            $themes = array();
            // Build theme data manually
            foreach ( $all_themes as $theme ) {
                $themes[$theme->stylesheet] = array(
                    'Name'      => $theme->get( 'Name' ),
                    'Author'    => $theme->get( 'Author' ),
                    'AuthorURI' => $theme->get( 'AuthorURI' ),
                    'Version'   => $theme->get( 'Version' ),
                    'Template'  => $theme->get( 'Template' ),
                    'Status'    => $theme->get( 'Status' ),
                );
            }
            if ( $themes ) {
                try {
                    $theme_scan_result = self::check_theme_vulnerabilities_memory_efficient( $themes );
                    if ( !empty( $theme_scan_result['vulnerabilities'] ) ) {
                        $found_vulnerabilities['themes'] = $theme_scan_result['vulnerabilities'];
                        $scan_summary['themes'] = $theme_scan_result['stats'];
                        $scan_summary['total_vulnerabilities_found'] += $theme_scan_result['stats']['vulnerabilities_found'];
                    } else {
                        $scan_summary['themes'] = $theme_scan_result['stats'];
                    }
                } catch ( \Exception $e ) {
                    // Use original theme scanning method as fallback
                    $vuln_theme_arr = false;
                    $vulns = self::load_vulnerabilities();
                    if ( !$vulns ) {
                        self::update_vuln_list();
                        $vulns = self::load_vulnerabilities();
                    }
                    if ( $vulns && isset( $vulns->themes ) ) {
                        $vuln_theme_arr = self::object_to_array( $vulns->themes );
                    }
                    // Get ignored slugs (plugins & themes)
                    $ignored_slugs = array();
                    if ( !empty( self::$options['ignored_plugin_slugs'] ) ) {
                        $ignored_slugs = array_map( 'trim', explode( "\n", self::$options['ignored_plugin_slugs'] ) );
                        $ignored_slugs = array_filter( $ignored_slugs );
                    }
                    if ( $themes && $vuln_theme_arr ) {
                        $theme_vulnerabilities = array();
                        $themes_checked = 0;
                        $themes_ignored = 0;
                        foreach ( $themes as $key => $ap ) {
                            // Skip if this theme is in the ignored list
                            if ( in_array( $key, $ignored_slugs, true ) ) {
                                ++$themes_ignored;
                                continue;
                            }
                            ++$themes_checked;
                            $findtheme = array_search( $key, array_column( $vuln_theme_arr, 'slug' ), true );
                            if ( false !== $findtheme ) {
                                $matched = $vuln_theme_arr[$findtheme];
                                // Same rule as streaming themes + plugins: EndExcluding exclusive, else Impact.
                                if ( self::installed_version_still_vulnerable( $ap['Version'], $matched ) ) {
                                    $desc = '';
                                    if ( isset( $matched['description'] ) ) {
                                        $desc = $matched['description'];
                                    }
                                    if ( isset( $matched['versionEndExcluding'] ) && '' !== $matched['versionEndExcluding'] ) {
                                        $theme_vulnerabilities[$key] = array(
                                            'name'                => $ap['Name'],
                                            'desc'                => $desc,
                                            'installedVersion'    => $ap['Version'],
                                            'versionEndExcluding' => $matched['versionEndExcluding'],
                                            'CVE_ID'              => $matched['CVE_ID'],
                                            'refs'                => $matched['refs'],
                                        );
                                    } else {
                                        $theme_vulnerabilities[$key] = array(
                                            'name'             => $ap['Name'],
                                            'desc'             => $desc,
                                            'installedVersion' => $ap['Version'],
                                            'versionImpact'    => $matched['versionImpact'],
                                            'CVE_ID'           => $matched['CVE_ID'],
                                            'refs'             => $matched['refs'],
                                        );
                                        if ( isset( $matched['recommendation'] ) ) {
                                            $theme_vulnerabilities[$key]['recommendation'] = $matched['recommendation'];
                                        }
                                    }
                                }
                            }
                        }
                        if ( !empty( $theme_vulnerabilities ) ) {
                            $found_vulnerabilities['themes'] = $theme_vulnerabilities;
                            $scan_summary['total_vulnerabilities_found'] += count( $theme_vulnerabilities );
                        }
                        $scan_summary['themes'] = array(
                            'themes_checked'         => $themes_checked,
                            'themes_ignored'         => $themes_ignored,
                            'vulnerabilities_found'  => count( $theme_vulnerabilities ),
                            'total_themes_installed' => count( $themes ),
                        );
                    }
                }
            }
            // ------------ Find WordPress vulnerabilities ------------
            $wp_vulnerabilities_found = 0;
            $lookup_id = 0;
            try {
                if ( !self::ensure_vuln_db_usable( 'WordPress' ) ) {
                    self::ensure_vulns_directory();
                } else {
                    $wp_file_path = self::resolve_vuln_jsonl_file_path( 'WordPress' );
                    if ( empty( $wp_file_path ) ) {
                        self::ensure_vulns_directory();
                    } else {
                        foreach ( self::stream_jsonl_records( $wp_file_path ) as $wpvuln ) {
                            if ( empty( $wpvuln['versionEndExcluding'] ) || empty( $wpvuln['CVE_ID'] ) ) {
                                continue;
                            }
                            $version_end_excluding = (string) $wpvuln['versionEndExcluding'];
                            if ( version_compare( $wp_version, $version_end_excluding, '<' ) ) {
                                $found_vulnerabilities['wordpress'][$lookup_id] = array(
                                    'desc'                => ( isset( $wpvuln['description'] ) ? $wpvuln['description'] : '' ),
                                    'versionEndExcluding' => $version_end_excluding,
                                    'CVE_ID'              => $wpvuln['CVE_ID'],
                                );
                                if ( isset( $wpvuln['recommendation'] ) ) {
                                    $found_vulnerabilities['wordpress'][$lookup_id]['recommendation'] = $wpvuln['recommendation'];
                                }
                                ++$lookup_id;
                                ++$wp_vulnerabilities_found;
                            }
                        }
                    }
                }
            } catch ( \Exception $e ) {
                $vulns = self::load_vulnerabilities();
                if ( !$vulns ) {
                    self::update_vuln_list();
                    $vulns = self::load_vulnerabilities();
                }
                $wordpressarr = false;
                if ( $vulns && isset( $vulns->wordpress ) ) {
                    $wordpressarr = self::object_to_array( $vulns->wordpress );
                }
                if ( $wordpressarr ) {
                    foreach ( $wordpressarr as $key => $wpvuln ) {
                        if ( empty( $wpvuln['versionEndExcluding'] ) || empty( $wpvuln['CVE_ID'] ) ) {
                            continue;
                        }
                        $version_end_excluding = (string) $wpvuln['versionEndExcluding'];
                        if ( version_compare( $wp_version, $version_end_excluding, '<' ) ) {
                            $found_vulnerabilities['wordpress'][$lookup_id] = array(
                                'desc'                => ( isset( $wpvuln['description'] ) ? $wpvuln['description'] : '' ),
                                'versionEndExcluding' => $version_end_excluding,
                                'CVE_ID'              => $wpvuln['CVE_ID'],
                            );
                            if ( isset( $wpvuln['recommendation'] ) ) {
                                $found_vulnerabilities['wordpress'][$lookup_id]['recommendation'] = $wpvuln['recommendation'];
                            }
                            ++$lookup_id;
                            ++$wp_vulnerabilities_found;
                        }
                    }
                }
            }
            // Add WordPress scan summary
            $scan_summary['wordpress'] = array(
                'wordpress_checked'     => 1,
                'vulnerabilities_found' => $wp_vulnerabilities_found,
                'current_version'       => $wp_version,
            );
            $scan_summary['total_vulnerabilities_found'] += $wp_vulnerabilities_found;
            self::store_vulnerability_scan_results( $found_vulnerabilities, $scan_summary );
            return $found_vulnerabilities;
        } finally {
            delete_transient( 'secnin_vuln_scan_running' );
        }
    }

    /**
     * Gets list of WordPress from official API and their security status
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @version v1.0.1  Wednesday, January 13th, 2021.
     * @return  mixed
     */
    public static function get_wp_ver_status() {
        if ( empty( self::$options['enable_vulns'] ) ) {
            return false;
        }
        $wp_vers_status = get_transient( 'wp_vers_status' );
        if ( false === $wp_vers_status ) {
            $request_url = 'https://api.wordpress.org/core/stable-check/1.0/';
            $response = wp_remote_get( $request_url );
            if ( !is_wp_error( $response ) && 200 === wp_remote_retrieve_response_code( $response ) ) {
                $body = wp_remote_retrieve_body( $response );
                $decoded_body = json_decode( $body );
                if ( !empty( $decoded_body ) ) {
                    $wp_vers_status = $decoded_body;
                    set_transient( 'wp_vers_status', $wp_vers_status, 12 * HOUR_IN_SECONDS );
                }
            }
        }
        return $wp_vers_status;
    }

    public static function get_vuln_details() {
        $counts = get_option( 'wf_sn_known_vuln_db_counts', false );
        if ( is_array( $counts ) && isset( $counts['plugins'], $counts['themes'], $counts['wordpress'] ) ) {
            return array(
                'plugins'   => (int) $counts['plugins'],
                'themes'    => (int) $counts['themes'],
                'wordpress' => (int) $counts['wordpress'],
            );
        }
        // Option not set yet. Do not load files; wait for update_vuln_list() to populate.
        return array(
            'plugins'   => 0,
            'themes'    => 0,
            'wordpress' => 0,
        );
    }

    /**
     * Returns number of known vulnerabilities across all types.
     *
     * Cache/count only — never loads the vulnerability database (safe for admin_menu).
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @version v1.0.1  Tuesday, July 28th, 2026.
     * @return  mixed
     */
    public static function return_vuln_count() {
        $cached = self::get_cached_vulnerabilities( false );
        if ( is_array( $cached ) ) {
            $count = get_option( 'wf_sn_vuln_count', false );
            if ( false === $count || !is_numeric( $count ) ) {
                $count = self::count_vulnerabilities_in_result( $cached );
                update_option( 'wf_sn_vuln_count', $count, false );
            }
            $count = (int) $count;
            return ( $count > 0 ? $count : false );
        }
        // Missing or expired cache: schedule background scan; keep showing last known count.
        self::schedule_vulnerability_scan();
        $stale = self::get_cached_vulnerabilities( true );
        if ( is_array( $stale ) ) {
            $total = self::count_vulnerabilities_in_result( $stale );
            return ( $total > 0 ? $total : false );
        }
        $count = get_option( 'wf_sn_vuln_count', false );
        if ( false !== $count && is_numeric( $count ) ) {
            $count = (int) $count;
            return ( $count > 0 ? $count : false );
        }
        return false;
    }

    /**
     * Renders vulnerability tab
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @version v1.0.1  Tuesday, January 10th, 2023.
     * @return  void
     */
    public static function render_vuln_page() {
        global $wp_version;
        if ( self::$options['enable_vulns'] ) {
            // Get the list of vulnerabilities
            $vulnerabilities = self::return_vulnerabilities();
            $needs_update = false;
            foreach ( array('plugins', 'themes', 'wordpress') as $type ) {
                $file_path = self::resolve_vuln_jsonl_file_path( $type );
                if ( empty( $file_path ) ) {
                    $needs_update = true;
                    break;
                }
            }
            if ( $needs_update ) {
                if ( !wp_next_scheduled( 'secnin_update_vuln_list' ) ) {
                    wp_schedule_single_event( time(), 'secnin_update_vuln_list' );
                }
                self::schedule_vulnerability_scan();
            }
            $vuln_details = self::get_vuln_details();
            $plugin_vulns_count = $vuln_details['plugins'];
            $theme_vulns_count = $vuln_details['themes'];
            $wp_vulns_count = $vuln_details['wordpress'];
            $total_vulnerabilities = $plugin_vulns_count + $wp_vulns_count + $theme_vulns_count;
        }
        // Get scan summary for better display
        $scan_summary = get_option( 'wf_sn_scan_summary', false );
        if ( !isset( $vulnerabilities ) ) {
            $vulnerabilities = array();
        }
        // Generate HTML for displaying vulnerability results
        $output = self::generate_vulnerability_display( $vulnerabilities, $scan_summary );
        $has_vulnerabilities = self::count_vulnerabilities_in_result( $vulnerabilities ) > 0;
        ?>
		<div class="submit-test-container">
			<div class="section sncard">
				<?php 
        if ( !$has_vulnerabilities ) {
            ?>
					<h2><span class="dashicons dashicons-shield-alt"></span> <?php 
            esc_html_e( 'Vulnerability Scanner', 'security-ninja' );
            ?></h2>
				<?php 
        }
        ?>
				<?php 
        $allowed_tags = wp_kses_allowed_html( 'post' );
        $allowed_tags['input'] = array(
            'id'      => true,
            'class'   => true,
            'type'    => true,
            'checked' => true,
            'name'    => true,
            'value'   => true,
            'for'     => true,
        );
        echo wp_kses( $output, $allowed_tags );
        ?>
			</div>
			<div class="section sncard settings-card">
				<form method="post" action="options.php">
					<?php 
        settings_fields( 'wf_sn_vu_settings_group' );
        ?>
					<h2 class="ss_header"><span class="dashicons dashicons-admin-generic"></span> <?php 
        esc_html_e( 'Settings', 'security-ninja' );
        ?></h2>
					<table class="form-table">
						<tbody>
							<tr valign="top">
								<th scope="row"><label for="wf_sn_vu_settings_group_enable_vulns">
										<h3><?php 
        esc_html_e( 'Vulnerability scanning', 'security-ninja' );
        ?></h3>
										<p class="description"><?php 
        esc_html_e( 'Checking for known vulnerabilites.', 'security-ninja' );
        ?></p>
									</label></th>
								<td class="sn-cf-options">
									<?php 
        \WPSecurityNinja\Plugin\Utils::create_toggle_switch( 'wf_sn_vu_settings_group_enable_vulns', array(
            'value'       => 1,
            'saved_value' => self::$options['enable_vulns'],
            'option_key'  => 'wf_sn_vu_settings_group[enable_vulns]',
        ) );
        ?>

								</td>
							</tr>

							<tr valign="top">
								<th scope="row"><label for="wf_sn_vu_settings_group_enable_admin_notification">
										<h3><?php 
        esc_html_e( 'Admin counter', 'security-ninja' );
        ?></h3>
										<p class="description"><?php 
        esc_html_e( 'Disable warning notice in admin pages.', 'security-ninja' );
        ?></p>
									</label></th>
								<td class="sn-cf-options">
									<?php 
        \WPSecurityNinja\Plugin\Utils::create_toggle_switch( 'wf_sn_vu_settings_group_enable_admin_notification', array(
            'saved_value' => self::$options['enable_admin_notification'],
            'option_key'  => 'wf_sn_vu_settings_group[enable_admin_notification]',
        ) );
        ?>

								</td>
							</tr>

							<tr valign="top">
								<th scope="row"><label for="wf_sn_vu_settings_group_enable_email_notice">
										<h3><?php 
        esc_html_e( 'Email warnings', 'security-ninja' );
        ?></h3>
										<p class="description"><?php 
        esc_html_e( 'Enable email notifications. Only when one or more vulnerabilites are detected.', 'security-ninja' );
        ?></p>
									</label></th>
								<td class="sn-cf-options">
									<?php 
        \WPSecurityNinja\Plugin\Utils::create_toggle_switch( 'wf_sn_vu_settings_group_enable_email_notice', array(
            'saved_value' => self::$options['enable_email_notice'],
            'option_key'  => 'wf_sn_vu_settings_group[enable_email_notice]',
        ) );
        ?>

								</td>
							</tr>

							<tr>
								<th scope="row"><label for="wf_sn_vu_settings_group_email_notice_recipient_">
										<h3><?php 
        esc_html_e( 'Email recipient', 'security-ninja' );
        ?></h3>
										<p class="description">
											<?php 
        esc_html_e( 'Who should get the warning? The system will send an email when a vulnerability is detected. The same findings are not emailed again within 24 hours; a new distinct set can send another email the same day.', 'security-ninja' );
        ?>
										</p>
									</label></th>
								<td></td>
							</tr>
							<tr>
								<td class="fullwidth">
									<input name="wf_sn_vu_settings_group[email_notice_recipient]" id="wf_sn_vu_settings_group_email_notice_recipient_" type="text" value="<?php 
        echo esc_attr( self::$options['email_notice_recipient'] );
        ?>" class="regular-text" placeholder="">
								</td>
							</tr>

							<tr>
								<th scope="row"><label for="wf_sn_vu_settings_group_email_grace_days">
										<h3><?php 
        esc_html_e( 'Email grace window', 'security-ninja' );
        ?></h3>
										<p class="description"><?php 
        esc_html_e( 'Optional wait before we email about a newly found, still-vulnerable plugin, theme, or WordPress version. The scanner and Events Logger still show the finding immediately. If you update it within the window, we do not send that email.', 'security-ninja' );
        ?></p>
									</label></th>
								<td class="sn-cf-options">
									<?php 
        $grace_days = ( isset( self::$options['email_grace_days'] ) ? (int) self::$options['email_grace_days'] : 0 );
        ?>
									<select name="wf_sn_vu_settings_group[email_grace_days]" id="wf_sn_vu_settings_group_email_grace_days">
										<?php 
        $grace_choices = array(
            0  => __( 'Send as soon as we find it', 'security-ninja' ),
            1  => __( 'Wait 1 day', 'security-ninja' ),
            3  => __( 'Wait 3 days', 'security-ninja' ),
            7  => __( 'Wait 7 days', 'security-ninja' ),
            14 => __( 'Wait 14 days', 'security-ninja' ),
        );
        if ( !isset( $grace_choices[$grace_days] ) ) {
            $grace_choices[$grace_days] = sprintf( 
                /* translators: %d: number of days */
                _n(
                    'Wait %d day',
                    'Wait %d days',
                    $grace_days,
                    'security-ninja'
                ),
                $grace_days
             );
            ksort( $grace_choices, SORT_NUMERIC );
        }
        foreach ( $grace_choices as $value => $label ) {
            printf(
                '<option value="%1$d"%2$s>%3$s</option>',
                (int) $value,
                selected( $grace_days, (int) $value, false ),
                esc_html( $label )
            );
        }
        ?>
									</select>
								</td>
							</tr>

							<tr>
								<th scope="row"><label for="wf_sn_vu_settings_group_ignored_plugin_slugs">
										<h3><?php 
        esc_html_e( 'Ignored Plugins & Themes', 'security-ninja' );
        ?></h3>
										<p class="description">
											<?php 
        esc_html_e( 'Enter plugin or theme folder names (one per line) that should be ignored during vulnerability scanning. These will be skipped even if vulnerabilities are detected.', 'security-ninja' );
        ?>
										</p>
									</label></th>
								<td></td>
							</tr>
							<tr>
								<td class="fullwidth">
									<textarea name="wf_sn_vu_settings_group[ignored_plugin_slugs]" id="wf_sn_vu_settings_group_ignored_plugin_slugs" rows="5" cols="50" class="large-text code" placeholder="plugin-folder-name"><?php 
        echo esc_textarea( self::$options['ignored_plugin_slugs'] );
        ?></textarea>
									<p class="description">
										<?php 
        esc_html_e( 'Example: designthemes-core-features or twentytwentyfour', 'security-ninja' );
        ?>
									</p>
								</td>
							</tr>
							<tr>
								<td colspan="2" class="fullwidth">
									<p class="submit"><input type="submit" value="<?php 
        esc_html_e( 'Save Changes', 'security-ninja' );
        ?>" class="input-button button-primary" name="Submit" />

								</td>
							</tr>
						</tbody>
					</table>

				</form>
			</div><!-- .card -->

			<?php 
        if ( self::$options['enable_vulns'] ) {
            ?>
			<div class="section sncard">
				<h2><span class="dashicons dashicons-update"></span> <?php 
            esc_html_e( 'Manual Vulnerability Scan', 'security-ninja' );
            ?></h2>
				<p><?php 
            esc_html_e( 'Click the button below to perform a manual vulnerability scan. This will check your installed plugins, themes, and WordPress version against the latest vulnerability database.', 'security-ninja' );
            ?></p>
				
				<div class="manual-scan-container">
					<button type="button" id="secnin-manual-vuln-scan" class="button button-secondary snbutton">
						<?php 
            esc_html_e( 'Run Manual Scan', 'security-ninja' );
            ?>
					</button>
					<span id="secnin-scan-status" class="scan-status" style="display: none;"></span>
				</div>
			</div>
			<?php 
        }
        ?>

			<?php 
        if ( self::$options['enable_vulns'] ) {
            $last_modified = self::get_vulnerabilities_last_modified();
            if ( $last_modified ) {
                ?>
					<div class="section sncard">
						<h3><?php 
                esc_html_e( 'Last Updated', 'security-ninja' );
                ?></h3>
						<div class="sn-vuln-update-list">
							<?php 
                $has_missing_or_outdated = false;
                $missing_files = array();
                $outdated_files = array();
                foreach ( $last_modified as $type => $timestamp ) {
                    // Ensure we have a valid timestamp
                    if ( $timestamp && is_numeric( $timestamp ) ) {
                        $current_time = time();
                        $time_diff = human_time_diff( $timestamp, $current_time );
                        // Check if file is outdated (older than 1 day)
                        $one_day_ago = $current_time - 1 * 24 * 60 * 60;
                        $is_outdated = $timestamp < $one_day_ago;
                        // If the timestamp is in the future or very recent, show appropriate message
                        if ( $timestamp > $current_time ) {
                            $time_diff = __( 'just now', 'security-ninja' );
                        } elseif ( $timestamp === $current_time ) {
                            $time_diff = __( 'just now', 'security-ninja' );
                        }
                        echo '<p>';
                        printf(
                            // translators: %1$s: Type, %2$s: Formatted date, %3$s: Time difference
                            '%1$s: %2$s (%3$s)',
                            '<strong>' . esc_html( ucfirst( $type ) ) . '</strong>',
                            esc_html( date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $timestamp ) ),
                            esc_html( $time_diff )
                        );
                        echo '</p>';
                        if ( $is_outdated ) {
                            $has_missing_or_outdated = true;
                            $outdated_files[] = $type;
                        }
                    } else {
                        // Check if the file actually exists (gzip preferred, legacy plaintext fallback).
                        $file_path = self::resolve_vuln_jsonl_file_path( $type );
                        if ( $file_path ) {
                            echo '<p>';
                            printf( '%1$s: %2$s', '<strong>' . esc_html( ucfirst( $type ) ) . '</strong>', esc_html__( 'File exists but timestamp unavailable', 'security-ninja' ) );
                            echo '</p>';
                        } else {
                            echo '<p>';
                            printf( '%1$s: %2$s', '<strong>' . esc_html( ucfirst( $type ) ) . '</strong>', esc_html__( 'File not found', 'security-ninja' ) );
                            echo '</p>';
                            $has_missing_or_outdated = true;
                            $missing_files[] = $type;
                        }
                    }
                }
                // Show single download button if any files are missing or outdated
                if ( $has_missing_or_outdated ) {
                    echo '<br><br><a href="#" class="button button-primary download-all-vuln-files">' . esc_html__( 'Download All Files', 'security-ninja' ) . '</a>';
                }
                ?>
						</div>
					</div>
					<?php 
            }
        }
        ?>

		</div>
		<?php 
    }

    /**
     * Display warning if test were never run
     *
     * @since   v0.0.1
     * @return  void
     */
    public static function admin_notice_vulnerabilities() {
        global $current_screen;
        if ( !isset( $current_screen ) || !is_object( $current_screen ) ) {
            return;
        }
        // dont show on the wizard page
        if ( strpos( $current_screen->id, 'security-ninja-wizard' ) !== false ) {
            return;
        }
        $notice = get_option( 'wf_sn_vu_vulns_notice' );
        $title = __( 'Vulnerability list updated', 'security-ninja' );
        if ( $notice ) {
            $allowed_tags = wp_kses_allowed_html( 'post' );
            // 'post' ?
            ?>
			<div class="secnin-notice notice notice-success is-dismissible" id="sn_vulnerability_updated">
				<h3><span class="dashicons dashicons-yes-alt"></span><?php 
            echo esc_html( $title );
            ?></h3>
				<p><?php 
            echo wp_kses( $notice, $allowed_tags );
            ?></p>
			</div>
			<?php 
            // lets delete till next time.
            delete_option( 'wf_sn_vu_vulns_notice' );
        }
        if ( !\PAnD::is_admin_notice_active( 'dismiss-vulnerabilities-notice-1' ) || wf_sn::is_plugin_page() ) {
            return;
        }
        $found_plugin_vulnerabilities = self::return_vulnerabilities();
        if ( $found_plugin_vulnerabilities ) {
            $total = 0;
            if ( isset( $found_plugin_vulnerabilities['plugins'] ) ) {
                $total = $total + count( $found_plugin_vulnerabilities['plugins'] );
            }
            if ( isset( $found_plugin_vulnerabilities['wordpress'] ) ) {
                $total = $total + count( $found_plugin_vulnerabilities['wordpress'] );
            }
            if ( isset( $found_plugin_vulnerabilities['themes'] ) ) {
                $total = $total + count( $found_plugin_vulnerabilities['themes'] );
            }
            if ( 0 === $total ) {
                return;
            }
            ?>
			<div data-dismissible="dismiss-vulnerabilities-notice-1" class="secnin-notice notice notice-error is-dismissible" id="sn_vulnerability_warning_dismiss">

				<h3><span class="dashicons dashicons-warning"></span>
					<?php 
            // translators: Shown if one or multiple vulnerabilities found
            echo esc_html( sprintf( _n(
                'You have %s known vulnerability on your website!',
                'You have %s known vulnerabilities on your website!',
                $total,
                'security-ninja'
            ), number_format_i18n( $total ) ) );
            ?>
				</h3>
				<p>
					<?php 
            printf( 'Visit the <a href="%s">Vulnerabilities tab</a> for more details.', esc_url( admin_url( 'admin.php?page=wf-sn#sn_vuln' ) ) );
            ?>
					- <a href="#" class="dismiss-this"><?php 
            esc_html_e( 'Dismiss warning for 24 hours.', 'security-ninja' );
            ?></a></p>
			</div>
			<?php 
        }
    }

    /**
     * Plugin activation routines
     *
     * @since   v0.0.1
     * @return  void
     */
    public static function activate() {
        // Schedule the first vulnerability list download (never block activation on network I/O).
        if ( !wp_next_scheduled( 'secnin_update_vuln_list' ) ) {
            wp_schedule_single_event( time(), 'secnin_update_vuln_list' );
        }
        self::schedule_vulnerability_scan();
    }

    /**
     * Sanitize settings on save
     *
     * @since   v0.0.1
     * @param   mixed   $values values to sanitize
     * @return  mixed
     */
    public static function sanitize_settings( $values ) {
        static $old_options = array(
            'enable_vulns'              => 0,
            'enable_outdated'           => 0,
            'enable_admin_notification' => 0,
            'enable_email_notice'       => 0,
            'email_notice_recipient'    => '',
            'email_grace_days'          => 0,
            'ignored_plugin_slugs'      => '',
        );
        if ( !is_array( $values ) ) {
            return $old_options;
        }
        $sanitized_values = array();
        foreach ( $values as $key => $value ) {
            switch ( $key ) {
                case 'enable_vulns':
                case 'enable_outdated':
                case 'enable_admin_notification':
                case 'enable_email_notice':
                    // Normalize to integer (0 or 1) for consistency
                    $sanitized_values[$key] = \WPSecurityNinja\Plugin\Utils::normalize_flag( $value );
                    break;
                case 'email_notice_recipient':
                    $sanitized_values[$key] = sanitize_text_field( $value );
                    break;
                case 'email_grace_days':
                    $days = (int) $value;
                    if ( $days < 0 ) {
                        $days = 0;
                    }
                    if ( $days > 14 ) {
                        $days = 14;
                    }
                    $sanitized_values[$key] = $days;
                    break;
                case 'ignored_plugin_slugs':
                    // Sanitize plugin slugs - remove empty lines and trim whitespace
                    $slugs = explode( "\n", $value );
                    $clean_slugs = array();
                    foreach ( $slugs as $slug ) {
                        $slug = trim( $slug );
                        if ( !empty( $slug ) ) {
                            $clean_slugs[] = sanitize_text_field( $slug );
                        }
                    }
                    $sanitized_values[$key] = implode( "\n", $clean_slugs );
                    break;
                default:
                    // Handle or log unknown keys
                    break;
            }
        }
        $return = array_merge( $old_options, $sanitized_values );
        delete_transient( 'wf_sn_return_vulnerabilities' );
        return $return;
    }

    /**
     * Routines that run on deactivation
     *
     * @since   v0.0.1
     * @return  void
     */
    public static function deactivate() {
        wp_clear_scheduled_hook( 'secnin_scan_vulnerabilities' );
        wp_clear_scheduled_hook( 'secnin_update_vuln_list' );
        wp_clear_scheduled_hook( 'secnin_mainwp_update_vuln_list' );
        wp_clear_scheduled_hook( 'secnin_daily_vulnerability_warning_check' );
        delete_transient( 'secnin_vuln_scan_running' );
        delete_transient( 'secnin_vuln_email_retry_scheduled' );
        if ( !\WPSecurityNinja\Plugin\Utils::should_remove_settings_on_deactivate() ) {
            return;
        }
        delete_option( 'wf_sn_vu_settings_group' );
        delete_option( 'wf_sn_vu_vulns' );
        delete_option( 'wf_sn_vu_outdated' );
        delete_option( 'wf_sn_vu_settings' );
        delete_option( 'wf_sn_vu_vulns_notice' );
        delete_option( 'wf_sn_vu_last_email' );
        delete_option( 'wf_sn_vu_last_email_hash' );
        delete_option( 'wf_sn_vulnerabilities_cache' );
        delete_option( 'wf_sn_vulnerabilities_cache_timestamp' );
        delete_option( 'wf_sn_vuln_count' );
        delete_option( 'wf_sn_scan_summary' );
        delete_option( 'wf_sn_known_vuln_db_counts' );
        delete_option( 'wf_sn_vu_last_update' );
        // Clean up validator options for all file types.
        foreach ( self::get_api_urls() as $type => $url ) {
            delete_option( 'wf_sn_vu_file_validators_' . $type );
        }
    }

    /**
     * Memory-efficient vulnerability check for specific plugins
     * Processes vulnerability file line by line instead of loading entire file into memory
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @version v1.0.1  Memory optimization - Friday, January 12th, 2024.
     * @version v1.0.2  Enhanced reporting - Friday, January 12th, 2024.
     * @param   array   $installed_plugins Array of installed plugins
     * @return  array   Array with vulnerabilities and scan statistics
     */
    public static function check_plugin_vulnerabilities_memory_efficient( $installed_plugins ) {
        $found_vulnerabilities = array();
        $scan_stats = array(
            'plugins_checked'         => 0,
            'plugins_ignored'         => 0,
            'vulnerabilities_found'   => 0,
            'lines_processed'         => 0,
            'total_plugins_installed' => count( $installed_plugins ),
        );
        if ( !self::ensure_vuln_db_usable( 'plugins' ) ) {
            self::ensure_vulns_directory();
            return array(
                'vulnerabilities' => array(),
                'stats'           => $scan_stats,
            );
        }
        $file_path = self::resolve_vuln_jsonl_file_path( 'plugins' );
        if ( empty( $file_path ) ) {
            self::ensure_vulns_directory();
            return array(
                'vulnerabilities' => array(),
                'stats'           => $scan_stats,
            );
        }
        // Get ignored plugin slugs
        $ignored_slugs = array();
        if ( !empty( self::$options['ignored_plugin_slugs'] ) ) {
            $ignored_slugs = array_map( 'trim', explode( "\n", self::$options['ignored_plugin_slugs'] ) );
            $ignored_slugs = array_filter( $ignored_slugs );
            // Remove empty entries
        }
        $ignored_set = array();
        if ( !empty( $ignored_slugs ) ) {
            $ignored_set = array_fill_keys( $ignored_slugs, true );
        }
        // Map installed plugins by slug for O(1) lookups.
        $plugin_slug_map = array();
        foreach ( $installed_plugins as $key => $plugin_data ) {
            $slug = strtok( $key, '/' );
            if ( !empty( $slug ) ) {
                $plugin_slug_map[$slug] = $plugin_data;
            }
        }
        // Count each installed plugin once. The database lists many rows per slug,
        // and a plugin with no row was still checked.
        foreach ( array_keys( $plugin_slug_map ) as $slug ) {
            if ( isset( $ignored_set[$slug] ) ) {
                ++$scan_stats['plugins_ignored'];
                continue;
            }
            ++$scan_stats['plugins_checked'];
        }
        $installed_set = array();
        if ( !empty( $plugin_slug_map ) ) {
            $installed_set = array_fill_keys( array_keys( $plugin_slug_map ), true );
        }
        foreach ( self::stream_jsonl_records( $file_path ) as $decoded_line ) {
            ++$scan_stats['lines_processed'];
            if ( !isset( $decoded_line['slug'] ) ) {
                continue;
            }
            // Only process if this plugin is installed
            $plugin_slug = $decoded_line['slug'];
            if ( !isset( $installed_set[$plugin_slug] ) ) {
                continue;
            }
            // Skip if this plugin is in the ignored list
            if ( isset( $ignored_set[$plugin_slug] ) ) {
                continue;
            }
            $installed_plugin = ( isset( $plugin_slug_map[$plugin_slug] ) ? $plugin_slug_map[$plugin_slug] : null );
            if ( !$installed_plugin ) {
                continue;
            }
            if ( self::installed_version_still_vulnerable( $installed_plugin['Version'], $decoded_line ) ) {
                $found_vulnerabilities[$plugin_slug] = self::build_vulnerability_match_data( $decoded_line, $installed_plugin['Name'], $installed_plugin['Version'] );
            }
        }
        $scan_stats['vulnerabilities_found'] = count( $found_vulnerabilities );
        return array(
            'vulnerabilities' => $found_vulnerabilities,
            'stats'           => $scan_stats,
        );
    }

    /**
     * Legacy plugin vulnerability checking method (fallback)
     * Uses the original approach of loading all vulnerabilities into memory
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 1st, 2021.
     * @version v1.0.1  Memory optimization - Friday, January 12th, 2024.
     * @param   array   $installed_plugins Array of installed plugins
     * @param   array   $vuln_plugin_arr   Array of all plugin vulnerabilities
     * @return  array   Array of found vulnerabilities
     */
    public static function check_plugin_vulnerabilities_legacy( $installed_plugins, $vuln_plugin_arr ) {
        $found_vulnerabilities = array();
        // Get ignored plugin slugs
        $ignored_slugs = array();
        if ( !empty( self::$options['ignored_plugin_slugs'] ) ) {
            $ignored_slugs = array_map( 'trim', explode( "\n", self::$options['ignored_plugin_slugs'] ) );
            $ignored_slugs = array_filter( $ignored_slugs );
            // Remove empty entries
        }
        foreach ( $installed_plugins as $key => $ap ) {
            $lookup_id = strtok( $key, '/' );
            // Skip if this plugin is in the ignored list
            if ( in_array( $lookup_id, $ignored_slugs, true ) ) {
                continue;
            }
            $findplugin = array_search( $lookup_id, array_column( $vuln_plugin_arr, 'slug' ), true );
            if ( false !== $findplugin ) {
                $row = $vuln_plugin_arr[$findplugin];
                // Same rule as streaming scan + email prune: EndExcluding exclusive, else Impact.
                if ( !self::installed_version_still_vulnerable( $ap['Version'], $row ) ) {
                    continue;
                }
                $description = '';
                if ( isset( $row['description'] ) ) {
                    $description = $row['description'];
                }
                if ( isset( $row['versionEndExcluding'] ) && '' !== $row['versionEndExcluding'] ) {
                    $found_vulnerabilities[$lookup_id] = array(
                        'name'                => $ap['Name'],
                        'desc'                => $description,
                        'installedVersion'    => $ap['Version'],
                        'versionEndExcluding' => $row['versionEndExcluding'],
                        'CVE_ID'              => $row['CVE_ID'],
                        'refs'                => $row['refs'],
                    );
                } else {
                    $found_vulnerabilities[$lookup_id] = array(
                        'name'             => $ap['Name'],
                        'desc'             => $description,
                        'installedVersion' => $ap['Version'],
                        'versionImpact'    => $row['versionImpact'],
                        'CVE_ID'           => $row['CVE_ID'],
                        'refs'             => $row['refs'],
                    );
                    if ( isset( $row['recommendation'] ) ) {
                        $found_vulnerabilities[$lookup_id]['recommendation'] = $row['recommendation'];
                    }
                }
            }
        }
        return $found_vulnerabilities;
    }

    /**
     * Handle manual vulnerability scan AJAX request
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 12th, 2024.
     * @return  void
     */
    public static function handle_manual_vuln_scan() {
        // Security checks
        if ( !current_user_can( 'manage_options' ) ) {
            wp_send_json_error( array(
                'message' => __( 'You do not have sufficient permissions to access this page.', 'security-ninja' ),
            ) );
        }
        // Verify nonce
        if ( !check_ajax_referer( 'secnin_manual_vuln_scan', 'nonce', false ) ) {
            wp_send_json_error( array(
                'message' => __( 'Security check failed.', 'security-ninja' ),
            ) );
        }
        // Check if vulnerability scanning is enabled
        if ( !self::$options['enable_vulns'] ) {
            wp_send_json_error( array(
                'message' => __( 'Vulnerability scanning is disabled.', 'security-ninja' ),
            ) );
        }
        // Rate limiting - prevent too frequent scans
        $last_scan = get_transient( 'secnin_manual_vuln_scan_last' );
        if ( $last_scan && time() - $last_scan < 60 ) {
            // 1 minute cooldown
            wp_send_json_error( array(
                'message' => __( 'Please wait at least 1 minute between manual scans.', 'security-ninja' ),
            ) );
        }
        // Set transient to prevent rapid successive scans
        set_transient( 'secnin_manual_vuln_scan_last', time(), 60 );
        // Clear cached results to force fresh scan
        delete_option( 'wf_sn_vulnerabilities_cache' );
        delete_option( 'wf_sn_vulnerabilities_cache_timestamp' );
        delete_option( 'wf_sn_vuln_count' );
        delete_option( 'wf_sn_scan_summary' );
        // Perform the vulnerability scan
        $vulnerabilities = self::return_vulnerabilities( array(
            'force' => true,
        ) );
        // Get scan summary for detailed reporting
        $scan_summary = get_option( 'wf_sn_scan_summary', false );
        // Count vulnerabilities found
        $vuln_count = 0;
        if ( $vulnerabilities ) {
            if ( isset( $vulnerabilities['plugins'] ) ) {
                $vuln_count += count( $vulnerabilities['plugins'] );
            }
            if ( isset( $vulnerabilities['themes'] ) ) {
                $vuln_count += count( $vulnerabilities['themes'] );
            }
            if ( isset( $vulnerabilities['wordpress'] ) ) {
                $vuln_count += count( $vulnerabilities['wordpress'] );
            }
        }
        // Log the manual scan with readable statistics
        $plugins_checked = 0;
        $themes_checked = 0;
        $wp_version = 'unknown';
        if ( $scan_summary ) {
            $plugins_checked = $scan_summary['plugins']['plugins_checked'] ?? 0;
            $themes_checked = $scan_summary['themes']['themes_checked'] ?? 0;
            $wp_version = $scan_summary['wordpress']['current_version'] ?? 'unknown';
        }
        // Debug: Log detailed breakdown
        $debug_details = array(
            'plugins_checked'       => number_format_i18n( $plugins_checked ),
            'themes_checked'        => number_format_i18n( $themes_checked ),
            'found_vulnerabilities' => number_format_i18n( $vuln_count ),
        );
        wf_sn_el_modules::log_event(
            'security_ninja',
            'vulnerabilities_manual_scan',
            'Manual vulnerability scan',
            array(
                'details' => $debug_details,
            )
        );
        // Build detailed completion message
        $completion_message = '';
        if ( $scan_summary ) {
            $completion_message = sprintf(
                /* translators: %1$s: Number of plugins checked, %2$s: Number of themes checked, %3$s: WordPress version */
                __( 'Scan completed successfully! Checked %1$s plugins, %2$s themes, and WordPress %3$s against the vulnerability database.', 'security-ninja' ),
                number_format_i18n( $scan_summary['plugins']['plugins_checked'] ?? 0 ),
                number_format_i18n( $scan_summary['themes']['themes_checked'] ?? 0 ),
                $scan_summary['wordpress']['current_version'] ?? 'unknown'
            );
            if ( $vuln_count > 0 ) {
                $completion_message .= ' ' . sprintf( 
                    /* translators: %s: Number of vulnerabilities found */
                    _n(
                        'Found %s vulnerability.',
                        'Found %s vulnerabilities.',
                        $vuln_count,
                        'security-ninja'
                    ),
                    number_format_i18n( $vuln_count )
                 );
            } else {
                $completion_message .= ' ' . __( 'No vulnerabilities found.', 'security-ninja' );
            }
        } else {
            $completion_message = sprintf( 
                /* translators: %s: Number of vulnerabilities found */
                _n(
                    'Scan completed. Found %s vulnerability.',
                    'Scan completed. Found %s vulnerabilities.',
                    $vuln_count,
                    'security-ninja'
                ),
                number_format_i18n( $vuln_count )
             );
        }
        // Return success response
        do_action( 'security_ninja_vulnerability_scan_done' );
        wp_send_json_success( array(
            'message'             => $completion_message,
            'vuln_count'          => $vuln_count,
            'has_vulnerabilities' => $vuln_count > 0,
            'scan_summary'        => $scan_summary,
        ) );
    }

    /**
     * Handle unauthorized AJAX requests for manual vulnerability scan
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 12th, 2024.
     * @return  void
     */
    public static function handle_manual_vuln_scan_denied() {
        wp_die( 'You do not have permission to perform this action.' );
    }

    /**
     * Enqueue admin scripts for manual vulnerability scan
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 12th, 2024.
     * @return  void
     */
    public static function enqueue_admin_scripts() {
        // Only enqueue on Security Ninja admin pages
        if ( !wf_sn::is_plugin_page() ) {
            return;
        }
        // Enqueue the manual scan JavaScript file
        wp_enqueue_script(
            'secnin-manual-vuln-scan',
            plugins_url( 'modules/vulnerabilities/js/manual-vuln-scan.js', WF_SN_BASE_FILE ),
            array('jquery'),
            wf_sn::$version,
            true
        );
        // Localize script for AJAX URL
        wp_localize_script( 'secnin-manual-vuln-scan', 'secnin_ajax', array(
            'ajaxurl' => admin_url( 'admin-ajax.php' ),
            'nonce'   => wp_create_nonce( 'secnin_manual_vuln_scan' ),
            'strings' => array(
                'scanning'           => __( 'Scanning...', 'security-ninja' ),
                'scanning_for_vulns' => __( 'Scanning for vulnerabilities...', 'security-ninja' ),
                'scan_completed'     => __( 'Scan completed successfully. Reloading the page!', 'security-ninja' ),
                'scan_failed'        => __( 'Scan failed!', 'security-ninja' ),
                'error_occurred'     => __( 'An error occurred during the scan. Please try again.', 'security-ninja' ),
                'run_scan'           => __( 'Run Manual Scan', 'security-ninja' ),
                'downloading'        => __( 'Downloading...', 'security-ninja' ),
                'download_completed' => __( 'Downloaded!', 'security-ninja' ),
                'download_failed'    => __( 'Download Failed', 'security-ninja' ),
            ),
        ) );
    }

    /**
     * Get a summary of the latest vulnerability scan
     * This can be used by other modules to display scan information
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 12th, 2024.
     * @return  array   Array with scan summary and vulnerability count
     */
    public static function get_scan_summary() {
        $vulnerabilities = self::return_vulnerabilities();
        $scan_summary = get_option( 'wf_sn_scan_summary', false );
        $vuln_count = 0;
        if ( $vulnerabilities ) {
            if ( isset( $vulnerabilities['plugins'] ) ) {
                $vuln_count += count( $vulnerabilities['plugins'] );
            }
            if ( isset( $vulnerabilities['themes'] ) ) {
                $vuln_count += count( $vulnerabilities['themes'] );
            }
            if ( isset( $vulnerabilities['wordpress'] ) ) {
                $vuln_count += count( $vulnerabilities['wordpress'] );
            }
        }
        return array(
            'vulnerabilities'     => $vulnerabilities,
            'scan_summary'        => $scan_summary,
            'vuln_count'          => $vuln_count,
            'has_vulnerabilities' => $vuln_count > 0,
        );
    }

    /**
     * Memory-efficient vulnerability check for themes
     * Processes vulnerability file line by line instead of loading entire file into memory
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 12th, 2024.
     * @param   array   $installed_themes Array of installed themes
     * @return  array   Array with vulnerabilities and scan statistics
     */
    public static function check_theme_vulnerabilities_memory_efficient( $installed_themes ) {
        $found_vulnerabilities = array();
        $scan_stats = array(
            'themes_checked'         => 0,
            'themes_ignored'         => 0,
            'vulnerabilities_found'  => 0,
            'lines_processed'        => 0,
            'total_themes_installed' => count( $installed_themes ),
        );
        if ( !self::ensure_vuln_db_usable( 'themes' ) ) {
            self::ensure_vulns_directory();
            return array(
                'vulnerabilities' => array(),
                'stats'           => $scan_stats,
            );
        }
        $file_path = self::resolve_vuln_jsonl_file_path( 'themes' );
        if ( empty( $file_path ) ) {
            self::ensure_vulns_directory();
            return array(
                'vulnerabilities' => array(),
                'stats'           => $scan_stats,
            );
        }
        $installed_set = array();
        if ( !empty( $installed_themes ) ) {
            $installed_set = array_fill_keys( array_keys( $installed_themes ), true );
        }
        // Get ignored theme slugs
        $ignored_slugs = array();
        if ( !empty( self::$options['ignored_plugin_slugs'] ) ) {
            $ignored_slugs = array_map( 'trim', explode( "\n", self::$options['ignored_plugin_slugs'] ) );
            $ignored_slugs = array_filter( $ignored_slugs );
            // Remove empty entries
        }
        $ignored_set = array();
        if ( !empty( $ignored_slugs ) ) {
            $ignored_set = array_fill_keys( $ignored_slugs, true );
        }
        // Count each installed theme once. A theme with no database row was still checked.
        foreach ( array_keys( $installed_themes ) as $theme_slug ) {
            if ( isset( $ignored_set[$theme_slug] ) ) {
                ++$scan_stats['themes_ignored'];
                continue;
            }
            ++$scan_stats['themes_checked'];
        }
        foreach ( self::stream_jsonl_records( $file_path ) as $decoded_line ) {
            ++$scan_stats['lines_processed'];
            if ( !isset( $decoded_line['slug'] ) ) {
                continue;
            }
            // Only process if this theme is installed
            $theme_slug = $decoded_line['slug'];
            if ( !isset( $installed_set[$theme_slug] ) ) {
                continue;
            }
            // Skip if this theme is in the ignored list
            if ( isset( $ignored_set[$theme_slug] ) ) {
                continue;
            }
            // Find the installed theme data
            $installed_theme = ( isset( $installed_themes[$theme_slug] ) ? $installed_themes[$theme_slug] : null );
            if ( !$installed_theme ) {
                continue;
            }
            if ( self::installed_version_still_vulnerable( $installed_theme['Version'], $decoded_line ) ) {
                $found_vulnerabilities[$theme_slug] = self::build_vulnerability_match_data( $decoded_line, $installed_theme['Name'], $installed_theme['Version'] );
            }
        }
        $scan_stats['vulnerabilities_found'] = count( $found_vulnerabilities );
        return array(
            'vulnerabilities' => $found_vulnerabilities,
            'stats'           => $scan_stats,
        );
    }

    /**
     * Generate HTML for displaying vulnerability results
     * This function can be reused across different pages
     *
     * @author  Lars Koudal
     * @since   v0.0.1
     * @version v1.0.0  Friday, January 12th, 2024.
     * @param   array   $vulnerabilities Array of found vulnerabilities
     * @param   array   $scan_summary    Optional scan summary statistics
     * @return  string  HTML output for vulnerability display
     */
    public static function generate_vulnerability_display( $vulnerabilities, $scan_summary = null ) {
        global $wp_version;
        $output = '';
        $has_vulnerabilities = self::count_vulnerabilities_in_result( $vulnerabilities ) > 0;
        if ( $has_vulnerabilities ) {
            $output .= '<h2 class="warning"><span class="dashicons dashicons-sos"></span>' . esc_html__( 'Vulnerabilities found on your system!', 'security-ninja' ) . '</h2>';
            // Display WordPress vulnerabilities
            if ( isset( $vulnerabilities['wordpress'] ) && !empty( $vulnerabilities['wordpress'] ) ) {
                $get_wp_ver_status = self::get_wp_ver_status();
                $wp_status = '';
                if ( isset( $get_wp_ver_status->{$wp_version} ) ) {
                    if ( 'insecure' === $get_wp_ver_status->{$wp_version} ) {
                        $wp_status = sprintf( 
                            /* translators: %s: WordPress version */
                            __( 'This version of WordPress (%1$s) is considered %2$s. You should upgrade as soon as possible.', 'security-ninja' ),
                            $wp_version,
                            '<strong>' . esc_html__( 'INSECURE', 'security-ninja' ) . '</strong>'
                         );
                    }
                    if ( 'outdated' === $get_wp_ver_status->{$wp_version} ) {
                        $wp_status = sprintf( 
                            /* translators: %s: WordPress version */
                            __( 'This version of WordPress (%1$s) is considered %2$s. You should upgrade as soon as possible.', 'security-ninja' ),
                            $wp_version,
                            '<strong>' . esc_html__( 'OUTDATED', 'security-ninja' ) . '</strong>'
                         );
                    }
                }
                $output .= '<div class="vuln vulnwordpress">';
                $output .= '<p>' . sprintf( 
                    /* translators: %s: WordPress version */
                    esc_html__( 'You are running WordPress version %s and there are known vulnerabilities that have been fixed in later versions. You should upgrade WordPress as soon as possible.', 'security-ninja' ),
                    esc_html( $wp_version )
                 ) . '</p>';
                if ( '' !== $wp_status ) {
                    $output .= '<div class="vulnrecommendation"><h2>' . wp_kses_post( $wp_status ) . '</h2></div>';
                }
                $output .= '<p>' . esc_html__( 'Known vulnerabilities', 'security-ninja' ) . '</p>';
                foreach ( $vulnerabilities['wordpress'] as $key => $wpvuln ) {
                    if ( isset( $wpvuln['versionEndExcluding'] ) ) {
                        $output .= '<h3><span class="dashicons dashicons-warning"></span> ' . esc_html( 'WordPress ' . $wpvuln['CVE_ID'] ) . '</h3>';
                        $output .= '<div class="wrap-collabsible">';
                        $output .= '<input id="collapsible-' . esc_attr( $key ) . '" class="toggle" type="checkbox">';
                        $output .= '<label for="collapsible-' . esc_attr( $key ) . '" class="lbl-toggle">' . esc_html__( 'Details', 'security-ninja' ) . '</label>';
                        $output .= '<div class="collapsible-content">';
                        $output .= '<div class="content-inner">';
                        if ( isset( $wpvuln['desc'] ) && '' !== $wpvuln['desc'] ) {
                            $output .= '<p class="vulndesc">' . esc_html( $wpvuln['desc'] ) . '</p>';
                        }
                        $output .= '<p class="vulnDetails">' . sprintf( 
                            /* translators: 1: WordPress version */
                            esc_html__( 'Fixed in WordPress version %1$s', 'security-ninja' ),
                            esc_attr( $wpvuln['versionEndExcluding'] )
                         ) . '</p>';
                        if ( isset( $wpvuln['CVE_ID'] ) && '' !== $wpvuln['CVE_ID'] ) {
                            $output .= '<p><span class="nvdlink">' . sprintf(
                                /* translators: %1$s: opening link tag, %2$s: CVE ID, %3$s: closing link tag */
                                esc_html__( 'More details: %1$sRead more about %2$s%3$s', 'security-ninja' ),
                                '<a href="' . esc_url( 'https://nvd.nist.gov/vuln/detail/' . $wpvuln['CVE_ID'] ) . '" target="_blank" rel="noopener">',
                                esc_html( $wpvuln['CVE_ID'] ),
                                '</a>'
                            ) . '</span></p>';
                        }
                        $output .= '</div></div></div>';
                    }
                }
                $output .= '</div>';
            }
            // Display plugin vulnerabilities
            if ( isset( $vulnerabilities['plugins'] ) && !empty( $vulnerabilities['plugins'] ) ) {
                $output .= '<p>' . esc_html__( 'You should upgrade to latest version or find a different plugin as soon as possible.', 'security-ninja' ) . '</p>';
                foreach ( $vulnerabilities['plugins'] as $key => $found_vuln ) {
                    $output .= '<div class="sncard vulnplugin snerror">';
                    $output .= '<h3><span class="dashicons dashicons-warning"></span>';
                    $output .= sprintf( 
                        /* translators: %1$s: Plugin name, %2$s: Plugin version */
                        esc_html__( 'Plugin: %1$s %2$s', 'security-ninja' ),
                        '<span class="plugin-name">' . esc_html( $found_vuln['name'] ) . '</span>',
                        '<span class="ver">v. ' . esc_html( $found_vuln['installedVersion'] ) . '</span>'
                     );
                    $output .= '</h3>';
                    if ( isset( $found_vuln['versionEndExcluding'] ) ) {
                        $searchurl = admin_url( 'plugins.php?s=' . rawurlencode( $found_vuln['name'] ) . '&plugin_status=all' );
                        $output .= '<div class="vulnrecommendation"><p>';
                        $output .= sprintf(
                            wp_kses( 
                                // translators: %1$s: URL for the update, %2$s: Plugin name, %3$s: Minimum version required
                                __( 'Update %2$s to minimum version %3$s <a href="%1$s">here</a>', 'security-ninja' ),
                                array(
                                    'a' => array(
                                        'href' => array(),
                                    ),
                                )
                             ),
                            esc_url( $searchurl ),
                            esc_html( $found_vuln['name'] ),
                            esc_html( $found_vuln['versionEndExcluding'] )
                        );
                        $output .= '</p></div>';
                    }
                    // Always show details section if we have any vulnerability information
                    $has_details = false;
                    if ( isset( $found_vuln['desc'] ) && '' !== $found_vuln['desc'] ) {
                        $has_details = true;
                    }
                    if ( isset( $found_vuln['refs'] ) && '' !== $found_vuln['refs'] ) {
                        $has_details = true;
                    }
                    if ( isset( $found_vuln['CVE_ID'] ) && '' !== $found_vuln['CVE_ID'] ) {
                        $has_details = true;
                    }
                    if ( $has_details ) {
                        $output .= '<div class="wrap-collabsible">';
                        $output .= '<input id="collapsible-' . esc_attr( $key ) . '" class="toggle" type="checkbox">';
                        $output .= '<label for="collapsible-' . esc_attr( $key ) . '" class="lbl-toggle">' . esc_html__( 'Details', 'security-ninja' ) . '</label>';
                        $output .= '<div class="collapsible-content">';
                        $output .= '<div class="content-inner">';
                        if ( isset( $found_vuln['desc'] ) && '' !== $found_vuln['desc'] ) {
                            $output .= '<p class="vulndesc">' . wp_kses_post( $found_vuln['desc'] ) . '</p>';
                        }
                        if ( isset( $found_vuln['refs'] ) && '' !== $found_vuln['refs'] ) {
                            $refs = json_decode( $found_vuln['refs'] );
                            if ( is_array( $refs ) ) {
                                $output .= '<h4>' . esc_html__( 'Read more:', 'security-ninja' ) . '</h4><ul>';
                                if ( isset( $found_vuln['CVE_ID'] ) && '' !== $found_vuln['CVE_ID'] ) {
                                    $output .= '<li><a href="' . esc_url( 'https://nvd.nist.gov/vuln/detail/' . $found_vuln['CVE_ID'] ) . '" target="_blank" class="exlink" rel="noopener">' . esc_attr( $found_vuln['CVE_ID'] ) . '</a></li>';
                                }
                                foreach ( $refs as $ref ) {
                                    $output .= self::format_vuln_ref_list_item( $ref );
                                }
                                $output .= '</ul>';
                            }
                        } elseif ( isset( $found_vuln['CVE_ID'] ) && '' !== $found_vuln['CVE_ID'] ) {
                            // Show CVE link even if no other references
                            $output .= '<h4>' . esc_html__( 'Read more:', 'security-ninja' ) . '</h4><ul>';
                            $output .= '<li><a href="' . esc_url( 'https://nvd.nist.gov/vuln/detail/' . $found_vuln['CVE_ID'] ) . '" target="_blank" class="exlink" rel="noopener">' . esc_attr( $found_vuln['CVE_ID'] ) . '</a></li>';
                            $output .= '</ul>';
                        }
                        $output .= '</div></div></div>';
                    }
                    $output .= '</div>';
                }
            }
            // Display theme vulnerabilities
            if ( isset( $vulnerabilities['themes'] ) && !empty( $vulnerabilities['themes'] ) ) {
                $output .= '<p>' . esc_html__( 'Warning - Vulnerable themes found! Note: comparison is made by folder name. Please verify the theme before deleting.', 'security-ninja' ) . '</p>';
                foreach ( $vulnerabilities['themes'] as $key => $found_vuln ) {
                    $output .= '<div class="sncard vulnplugin snerror">';
                    $output .= '<h3><span class="dashicons dashicons-warning"></span>';
                    $output .= sprintf( 
                        /* translators: %1$s: Theme name, %2$s: Theme version */
                        esc_html__( 'Theme: %1$s %2$s', 'security-ninja' ),
                        '<span class="theme-name">' . esc_html( $found_vuln['name'] ) . '</span>',
                        '<span class="ver">v. ' . esc_html( $found_vuln['installedVersion'] ) . '</span>'
                     );
                    $output .= '</h3>';
                    if ( isset( $found_vuln['versionEndExcluding'] ) ) {
                        $searchurl = admin_url( 'themes.php' );
                        $output .= '<div class="vulnrecommendation"><p>';
                        $output .= sprintf(
                            // translators: %1$s: URL for the update, %2$s: Theme name, %3$s: Minimum version required
                            __( 'Update %2$s to minimum version %3$s. You can do it %1$s.', 'security-ninja' ),
                            '<a href="' . esc_url( $searchurl ) . '">' . esc_html__( 'here', 'security-ninja' ) . '</a>',
                            esc_html( $found_vuln['name'] ),
                            esc_html( $found_vuln['versionEndExcluding'] )
                        );
                        $output .= '</p></div>';
                    }
                    // Always show details section if we have any vulnerability information
                    $has_details = false;
                    if ( isset( $found_vuln['desc'] ) && '' !== $found_vuln['desc'] ) {
                        $has_details = true;
                    }
                    if ( isset( $found_vuln['refs'] ) && '' !== $found_vuln['refs'] ) {
                        $has_details = true;
                    }
                    if ( isset( $found_vuln['CVE_ID'] ) && '' !== $found_vuln['CVE_ID'] ) {
                        $has_details = true;
                    }
                    if ( $has_details ) {
                        $output .= '<div class="wrap-collabsible">';
                        $output .= '<input id="collapsible-' . esc_attr( $key ) . '" class="toggle" type="checkbox">';
                        $output .= '<label for="collapsible-' . esc_attr( $key ) . '" class="lbl-toggle">' . esc_html__( 'Details', 'security-ninja' ) . '</label>';
                        $output .= '<div class="collapsible-content">';
                        $output .= '<div class="content-inner">';
                        if ( isset( $found_vuln['desc'] ) && '' !== $found_vuln['desc'] ) {
                            $output .= '<p class="vulndesc">' . esc_html( $found_vuln['desc'] ) . '</p>';
                        }
                        if ( isset( $found_vuln['refs'] ) && '' !== $found_vuln['refs'] ) {
                            $refs = json_decode( $found_vuln['refs'] );
                            if ( is_array( $refs ) ) {
                                $output .= '<h4>' . esc_html__( 'Read more:', 'security-ninja' ) . '</h4><ul>';
                                if ( isset( $found_vuln['CVE_ID'] ) && '' !== $found_vuln['CVE_ID'] ) {
                                    $output .= '<li><a href="' . esc_url( 'https://nvd.nist.gov/vuln/detail/' . $found_vuln['CVE_ID'] ) . '" target="_blank" class="exlink" rel="noopener">' . esc_attr( $found_vuln['CVE_ID'] ) . '</a></li>';
                                }
                                foreach ( $refs as $ref ) {
                                    $output .= self::format_vuln_ref_list_item( $ref );
                                }
                                $output .= '</ul>';
                            }
                        } elseif ( isset( $found_vuln['CVE_ID'] ) && '' !== $found_vuln['CVE_ID'] ) {
                            // Show CVE link even if no other references
                            $output .= '<h4>' . esc_html__( 'Read more:', 'security-ninja' ) . '</h4><ul>';
                            $output .= '<li><a href="' . esc_url( 'https://nvd.nist.gov/vuln/detail/' . $found_vuln['CVE_ID'] ) . '" target="_blank" class="exlink" rel="noopener">' . esc_attr( $found_vuln['CVE_ID'] ) . '</a></li>';
                            $output .= '</ul>';
                        }
                        $output .= '</div></div></div>';
                    }
                    $output .= '</div>';
                }
            }
        } else {
            // Recurring list-update cron is always scheduled — do not treat it as a pending site scan.
            $scan_pending = empty( $scan_summary ) || wp_next_scheduled( 'secnin_scan_vulnerabilities' ) || (bool) get_transient( 'secnin_vuln_scan_running' );
            if ( $scan_pending && empty( $scan_summary ) ) {
                $output .= '<div class="noerrorsfound">';
                $output .= '<h3>' . esc_html__( 'Scan in progress', 'security-ninja' ) . '</h3>';
                $output .= '<p>' . esc_html__( 'A vulnerability scan is scheduled or running in the background. Results will appear here when it finishes. You can also use Scan Now.', 'security-ninja' ) . '</p>';
                $output .= '</div>';
            } else {
                // No vulnerabilities found
                $output .= '<div class="noerrorsfound">';
                $output .= '<h3>' . esc_html__( 'Great news!', 'security-ninja' ) . '</h3>';
                $output .= '<p>' . esc_html__( 'No vulnerabilities found.', 'security-ninja' ) . '</p>';
                $output .= '</div>';
                // Show scan summary if available
                if ( $scan_summary ) {
                    $output .= '<p>' . sprintf(
                        /* translators: %1$s: Number of plugins checked, %2$s: Number of themes checked, %3$s: WordPress version */
                        esc_html__( 'Scan completed: %1$s plugins, %2$s themes, WordPress %3$s checked against vulnerability database.', 'security-ninja' ),
                        number_format_i18n( $scan_summary['plugins']['plugins_checked'] ?? 0 ),
                        number_format_i18n( $scan_summary['themes']['themes_checked'] ?? 0 ),
                        $scan_summary['wordpress']['current_version'] ?? 'unknown'
                    ) . '</p>';
                }
            }
        }
        return $output;
    }

    /**
     * Handle AJAX request to download all vulnerability files
     *
     * @author  Lars Koudal
     * @since   v1.0.1
     * @version v1.0.0  Tuesday, June 11th, 2024.
     * @access  public static
     * @return  void
     */
    public static function handle_download_all_vuln_files() {
        // Verify nonce
        if ( !check_ajax_referer( 'secnin_manual_vuln_scan', 'nonce', false ) ) {
            wp_send_json_error( array(
                'message' => __( 'Security check failed.', 'security-ninja' ),
            ) );
        }
        // Check user permissions
        if ( !current_user_can( 'manage_options' ) ) {
            wp_send_json_error( array(
                'message' => __( 'You do not have permission to perform this action.', 'security-ninja' ),
            ) );
        }
        $success_count = 0;
        $error_count = 0;
        $errors = array();
        $results = array();
        // Download all vulnerability files using conditional GET.
        foreach ( self::get_api_urls() as $file_type => $api_url ) {
            $result = self::download_vuln_file_with_conditional_get( $file_type, $api_url );
            $results[$file_type] = $result;
            if ( $result && !empty( $result['success'] ) && self::resolve_vuln_jsonl_file_path( $file_type ) ) {
                ++$success_count;
            } else {
                ++$error_count;
                /* translators: %s: Vulnerability type */
                $errors[] = sprintf( __( 'Failed to download %s data.', 'security-ninja' ), ucfirst( $file_type ) );
            }
        }
        if ( $success_count > 0 && 0 === $error_count ) {
            // All files downloaded successfully
            wp_send_json_success( array(
                'message' => __( 'All vulnerability files downloaded successfully.', 'security-ninja' ),
            ) );
        } elseif ( $success_count > 0 && $error_count > 0 ) {
            // Some files downloaded, some failed
            wp_send_json_success( array(
                'message' => sprintf(
                    /* translators: %1$d: Number of files downloaded, %2$d: Number of files failed, %3$s: List of failed files */
                    __( 'Downloaded %1$d files successfully. %2$d files failed: %3$s', 'security-ninja' ),
                    $success_count,
                    $error_count,
                    implode( ', ', $errors )
                ),
            ) );
        } else {
            // All files failed
            wp_send_json_error( array(
                'message' => sprintf( 
                    /* translators: %s: Vulnerability type */
                    __( 'Failed to download vulnerability files: %s', 'security-ninja' ),
                    implode( ', ', $errors )
                 ),
            ) );
        }
    }

}

// hook everything up
add_action( 'plugins_loaded', array(__NAMESPACE__ . '\\Wf_Sn_Vu', 'init') );
// when deativated clean up
register_deactivation_hook( WF_SN_BASE_FILE, array(__NAMESPACE__ . '\\Wf_Sn_Vu', 'deactivate') );