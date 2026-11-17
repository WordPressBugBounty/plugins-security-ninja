<?php

/**
 * WordPress Abilities: free read-only security findings for AI clients.
 *
 * @package Security_Ninja
 */
namespace WPSecurityNinja\Plugin;

use function WPSecurityNinja\Plugin\secnin_fs;
if ( !defined( 'ABSPATH' ) ) {
    exit;
}
/**
 * Class Wf_Sn_Abilities
 */
class Wf_Sn_Abilities {
    const CATEGORY = 'security-ninja';

    const OPTION_KEY = 'wf_sn_abilities_enabled';

    const LIST_CAP = 50;

    const SUMMARY_CHARS = 400;

    /**
     * REST request currently dispatching an ability, when there is one.
     *
     * @var \WP_REST_Request|null
     */
    private static $rest_request = null;

    /**
     * Bootstrap setting + abilities hooks.
     *
     * @return void
     */
    public static function init() {
        add_action( 'admin_init', array(__CLASS__, 'register_setting') );
        // Audit toggle even when Abilities API is unavailable (older WP).
        add_action(
            'update_option_' . self::OPTION_KEY,
            array(__CLASS__, 'on_option_updated'),
            10,
            2
        );
        add_action(
            'add_option_' . self::OPTION_KEY,
            array(__CLASS__, 'on_option_added'),
            10,
            2
        );
        add_filter(
            'rest_pre_dispatch',
            array(__CLASS__, 'capture_rest_request'),
            10,
            3
        );
        if ( !function_exists( 'wp_register_ability' ) || !function_exists( 'wp_register_ability_category' ) ) {
            return;
        }
        add_action( 'wp_abilities_api_categories_init', array(__CLASS__, 'register_category') );
        add_action( 'wp_abilities_api_init', array(__CLASS__, 'register_abilities') );
        // Hide SN abilities from list/discover for non-admins (REST + MCP Adapter).
        add_filter(
            'wp_get_abilities_item_include',
            array(__CLASS__, 'filter_ability_list_include'),
            10,
            2
        );
    }

    /**
     * Only administrators see Security Ninja abilities in list/discover responses.
     *
     * Execute remains gated by permission_callback / can_execute().
     *
     * @param bool       $include Whether to include the ability.
     * @param \WP_Ability $ability Ability object.
     * @return bool
     */
    public static function filter_ability_list_include( $include, $ability ) {
        if ( !$include || !is_object( $ability ) || !method_exists( $ability, 'get_name' ) ) {
            return $include;
        }
        $name = (string) $ability->get_name();
        if ( 0 !== strpos( $name, self::CATEGORY . '/' ) ) {
            return $include;
        }
        return current_user_can( 'manage_options' );
    }

    /**
     * Register the Overview toggle option.
     *
     * @return void
     */
    public static function register_setting() {
        register_setting( 'wf_sn_abilities', self::OPTION_KEY, array(
            'type'              => 'integer',
            'sanitize_callback' => array(__CLASS__, 'sanitize_enabled'),
            'default'           => 0,
        ) );
    }

    /**
     * Sanitize the enable toggle to 0 or 1.
     *
     * @param mixed $value Raw value.
     * @return int
     */
    public static function sanitize_enabled( $value ) {
        return ( (int) $value === 1 ? 1 : 0 );
    }

    /**
     * Whether abilities are exposed (default off).
     *
     * @return bool
     */
    public static function is_enabled() {
        $enabled = 1 === (int) get_option( self::OPTION_KEY, 0 );
        /**
         * Filter whether Security Ninja abilities are registered.
         *
         * @param bool $enabled Current stored setting.
         */
        return (bool) apply_filters( 'wf_sn_abilities_enabled', $enabled );
    }

    /**
     * Saved toggle value for UI (0 or 1). Ignores the runtime filter.
     *
     * @return int
     */
    public static function get_saved_value() {
        return ( 1 === (int) get_option( self::OPTION_KEY, 0 ) ? 1 : 0 );
    }

    /**
     * Register ability category when exposure is on.
     *
     * @return void
     */
    public static function register_category() {
        if ( !self::is_enabled() ) {
            return;
        }
        $plugin_name = Utils::get_branded_plugin_name();
        wp_register_ability_category( self::CATEGORY, array(
            'label'       => $plugin_name,
            'description' => sprintf( 
                /* translators: %s: plugin display name */
                __( 'Read-only security findings from %s.', 'security-ninja' ),
                $plugin_name
             ),
        ) );
    }

    /**
     * Register free abilities, then Pro abilities when premium code is available.
     *
     * @return void
     */
    public static function register_abilities() {
        if ( !self::is_enabled() ) {
            return;
        }
        foreach ( self::definitions() as $def ) {
            wp_register_ability( self::CATEGORY . '/' . $def['slug'], self::base_args(
                $def['label'],
                $def['description'],
                $def['callback'],
                $def['output_schema'],
                self::definition_extra( $def )
            ) );
        }
    }

    /**
     * Schema properties shared by list-style ability responses.
     *
     * @return array<string,array<string,mixed>>
     */
    public static function list_meta_schema_properties() {
        return array(
            'data_status' => array(
                'type' => 'string',
            ),
            'last_run'    => array(
                'type' => array('integer', 'null'),
            ),
            'truncated'   => array(
                'type' => 'boolean',
            ),
            'returned'    => array(
                'type' => 'integer',
            ),
        );
    }

    /**
     * Required keys for list-style responses.
     *
     * @param array<int,string> $extra Extra required keys.
     * @return array<int,string>
     */
    public static function list_meta_required( array $extra = array() ) {
        return array_values( array_unique( array_merge( $extra, array(
            'data_status',
            'last_run',
            'truncated',
            'returned'
        ) ) ) );
    }

    /**
     * Merge list metadata onto a payload.
     *
     * @param array        $payload Payload without meta.
     * @param string       $data_status never_run|ready.
     * @param int|null     $last_run Unix timestamp or null.
     * @param int          $total Full match count before cap.
     * @param int          $returned Items actually returned.
     * @return array
     */
    public static function with_list_meta(
        array $payload,
        $data_status,
        $last_run,
        $total,
        $returned
    ) {
        $total = max( 0, (int) $total );
        $returned = max( 0, (int) $returned );
        $payload['data_status'] = ( 'ready' === $data_status ? 'ready' : 'never_run' );
        $payload['last_run'] = ( null === $last_run || '' === $last_run ? null : (int) $last_run );
        $payload['truncated'] = $total > $returned;
        $payload['returned'] = $returned;
        return $payload;
    }

    /**
     * Free ability definitions.
     *
     * @return array<string, array<string, mixed>>
     */
    public static function definitions() {
        $plugin_name = Utils::get_branded_plugin_name();
        $meta_props = self::list_meta_schema_properties();
        return array(
            'get-failed-tests'         => array(
                'slug'          => 'get-failed-tests',
                'label'         => __( 'Get Failed and Warning Tests', 'security-ninja' ),
                'description'   => sprintf( 
                    /* translators: %s: plugin display name */
                    __( 'Returns failed and warning Security Tests from %s with titles and short explanations.', 'security-ninja' ),
                    $plugin_name
                 ),
                'callback'      => array(__CLASS__, 'execute_get_failed_tests'),
                'output_schema' => array(
                    'type'                 => 'object',
                    'additionalProperties' => false,
                    'required'             => self::list_meta_required( array('total', 'items') ),
                    'properties'           => array_merge( array(
                        'total' => array(
                            'type' => 'integer',
                        ),
                        'items' => array(
                            'type'  => 'array',
                            'items' => array(
                                'type'                 => 'object',
                                'additionalProperties' => false,
                                'properties'           => array(
                                    'testid'  => array(
                                        'type' => 'string',
                                    ),
                                    'status'  => array(
                                        'type' => 'string',
                                    ),
                                    'title'   => array(
                                        'type' => 'string',
                                    ),
                                    'summary' => array(
                                        'type' => 'string',
                                    ),
                                ),
                            ),
                        ),
                    ), $meta_props ),
                ),
            ),
            'get-open-vulnerabilities' => array(
                'slug'          => 'get-open-vulnerabilities',
                'label'         => __( 'Get Open Vulnerabilities', 'security-ninja' ),
                'description'   => sprintf( 
                    /* translators: %s: plugin display name */
                    __( 'Returns cached open vulnerabilities from the %s Vulnerability Scanner.', 'security-ninja' ),
                    $plugin_name
                 ),
                'callback'      => array(__CLASS__, 'execute_get_open_vulnerabilities'),
                'output_schema' => array(
                    'type'                 => 'object',
                    'additionalProperties' => false,
                    'required'             => self::list_meta_required( array('total', 'items') ),
                    'properties'           => array_merge( array(
                        'total' => array(
                            'type' => 'integer',
                        ),
                        'items' => array(
                            'type'  => 'array',
                            'items' => array(
                                'type'                 => 'object',
                                'additionalProperties' => false,
                                'properties'           => array(
                                    'type'              => array(
                                        'type' => 'string',
                                    ),
                                    'name'              => array(
                                        'type' => 'string',
                                    ),
                                    'title'             => array(
                                        'type' => 'string',
                                    ),
                                    'severity'          => array(
                                        'type' => 'string',
                                    ),
                                    'installed_version' => array(
                                        'type' => 'string',
                                    ),
                                    'fixed_in'          => array(
                                        'type' => 'string',
                                    ),
                                    'cve_id'            => array(
                                        'type' => 'string',
                                    ),
                                ),
                            ),
                        ),
                    ), $meta_props ),
                ),
            ),
            'get-core-findings'        => array(
                'slug'          => 'get-core-findings',
                'label'         => __( 'Get Core Scanner Findings', 'security-ninja' ),
                'description'   => sprintf( 
                    /* translators: %s: plugin display name */
                    __( 'Returns modified, missing, and unknown core file counts and names from the %s Core Scanner.', 'security-ninja' ),
                    $plugin_name
                 ),
                'callback'      => array(__CLASS__, 'execute_get_core_findings'),
                'output_schema' => array(
                    'type'                 => 'object',
                    'additionalProperties' => false,
                    'required'             => self::list_meta_required( array(
                        'modified',
                        'missing',
                        'unknown',
                        'files'
                    ) ),
                    'properties'           => array_merge( array(
                        'modified' => array(
                            'type' => 'integer',
                        ),
                        'missing'  => array(
                            'type' => 'integer',
                        ),
                        'unknown'  => array(
                            'type' => 'integer',
                        ),
                        'files'    => array(
                            'type'  => 'array',
                            'items' => array(
                                'type'                 => 'object',
                                'additionalProperties' => false,
                                'properties'           => array(
                                    'kind' => array(
                                        'type' => 'string',
                                    ),
                                    'path' => array(
                                        'type' => 'string',
                                    ),
                                ),
                            ),
                        ),
                    ), $meta_props ),
                ),
            ),
            'run-security-tests'       => array(
                'slug'          => 'run-security-tests',
                'label'         => __( 'Run Security Tests', 'security-ninja' ),
                'description'   => sprintf( 
                    /* translators: %s: plugin display name */
                    __( 'Runs the %s security tests now and returns the new score. This writes fresh results. It does not start the vulnerability, core, or malware scanners.', 'security-ninja' ),
                    $plugin_name
                 ),
                'callback'      => array(__CLASS__, 'execute_run_security_tests'),
                'annotations'   => array(
                    'readonly'    => false,
                    'destructive' => false,
                    'idempotent'  => true,
                ),
                'output_schema' => array(
                    'type'                 => 'object',
                    'additionalProperties' => false,
                    'required'             => self::list_meta_required( array(
                        'score',
                        'good',
                        'bad',
                        'warning'
                    ) ),
                    'properties'           => array_merge( array(
                        'score'   => array(
                            'type' => 'integer',
                        ),
                        'good'    => array(
                            'type' => 'integer',
                        ),
                        'bad'     => array(
                            'type' => 'integer',
                        ),
                        'warning' => array(
                            'type' => 'integer',
                        ),
                    ), $meta_props ),
                ),
            ),
        );
    }

    /**
     * Optional registration extras from an ability definition.
     *
     * @param array<string,mixed> $def Ability definition.
     * @return array<string,mixed>
     */
    public static function definition_extra( array $def ) {
        $extra = array();
        if ( isset( $def['input_schema'] ) && is_array( $def['input_schema'] ) ) {
            $extra['input_schema'] = $def['input_schema'];
        }
        if ( isset( $def['annotations'] ) && is_array( $def['annotations'] ) ) {
            $extra['annotations'] = $def['annotations'];
        }
        return $extra;
    }

    /**
     * Shared ability registration args.
     *
     * @param string   $label            Label.
     * @param string   $description      Description.
     * @param callable $execute_callback Callback.
     * @param array    $output_schema    Schema.
     * @param array    $extra            Optional input_schema and annotations overrides.
     * @return array<string,mixed>
     */
    public static function base_args(
        $label,
        $description,
        $execute_callback,
        array $output_schema,
        array $extra = array()
    ) {
        $args = array(
            'label'               => $label,
            'description'         => $description,
            'category'            => self::CATEGORY,
            'input_schema'        => array(
                'type'                 => 'object',
                'default'              => array(),
                'additionalProperties' => false,
            ),
            'output_schema'       => $output_schema,
            'execute_callback'    => $execute_callback,
            'permission_callback' => static function () {
                return self::is_enabled() && current_user_can( 'manage_options' );
            },
            'meta'                => array(
                'annotations'  => array(
                    'readonly'    => true,
                    'destructive' => false,
                    'idempotent'  => true,
                ),
                'public'       => true,
                'show_in_rest' => true,
                'mcp'          => array(
                    'public' => true,
                    'type'   => 'tool',
                ),
            ),
        );
        if ( isset( $extra['input_schema'] ) && is_array( $extra['input_schema'] ) ) {
            $args['input_schema'] = $extra['input_schema'];
        }
        if ( isset( $extra['annotations'] ) && is_array( $extra['annotations'] ) ) {
            $args['meta']['annotations'] = $extra['annotations'];
        }
        return $args;
    }

    /**
     * Defense-in-depth gate for execute callbacks (option on + admin).
     *
     * @return bool
     */
    public static function can_execute() {
        return self::is_enabled() && current_user_can( 'manage_options' );
    }

    /**
     * Gate execute callbacks with a clear WP_Error (not empty success).
     *
     * @return true|\WP_Error
     */
    public static function require_execute() {
        if ( !self::is_enabled() ) {
            return new \WP_Error('secnin_abilities_disabled', __( 'Connected AI tools are turned off. Enable them under Security Ninja → Overview.', 'security-ninja' ), array(
                'status' => 403,
            ));
        }
        if ( !current_user_can( 'manage_options' ) ) {
            return new \WP_Error('secnin_abilities_forbidden', __( 'Only administrators can read Security Ninja findings through Connected AI tools.', 'security-ninja' ), array(
                'status' => 403,
            ));
        }
        return true;
    }

    /**
     * Log Connected AI tools toggle changes to Events Logger.
     *
     * @param mixed $old_value Previous option value.
     * @param mixed $value     New option value.
     * @return void
     */
    public static function on_option_updated( $old_value, $value ) {
        $old = ( 1 === (int) $old_value ? 1 : 0 );
        $new = ( 1 === (int) $value ? 1 : 0 );
        if ( $old === $new ) {
            return;
        }
        self::log_toggle_event( $new );
    }

    /**
     * Log first-time option creation (enable path).
     *
     * @param string $option Option name.
     * @param mixed  $value  New value.
     * @return void
     */
    public static function on_option_added( $option, $value ) {
        unset($option);
        if ( 1 !== (int) $value ) {
            return;
        }
        self::log_toggle_event( 1 );
    }

    /**
     * Write toggle audit event (no findings payload).
     *
     * @param int $enabled 1 enabled, 0 disabled.
     * @return void
     */
    public static function log_toggle_event( $enabled ) {
        $enabled = ( 1 === (int) $enabled ? 1 : 0 );
        if ( $enabled ) {
            self::maybe_log_event( 'connected_ai_enabled', __( 'Connected AI tools enabled. MCP clients can read security findings.', 'security-ninja' ), array(
                'enabled' => 1,
            ) );
            return;
        }
        self::maybe_log_event( 'connected_ai_disabled', __( 'Connected AI tools disabled. MCP clients can no longer read security findings.', 'security-ninja' ), array(
            'enabled' => 0,
        ) );
    }

    /**
     * Write one Events Logger row for a successful ability execute (slug only).
     *
     * @param string $ability_slug Ability slug without category prefix.
     * @return void
     */
    public static function log_execute_event( $ability_slug ) {
        $ability_slug = sanitize_key( (string) $ability_slug );
        if ( '' === $ability_slug ) {
            return;
        }
        $labels = array(
            'get-failed-tests'         => __( 'failed and warning security tests', 'security-ninja' ),
            'get-open-vulnerabilities' => __( 'open vulnerabilities', 'security-ninja' ),
            'get-core-findings'        => __( 'core scanner findings', 'security-ninja' ),
            'get-malware-findings'     => __( 'malware findings', 'security-ninja' ),
            'get-protection-status'    => __( 'protection status', 'security-ninja' ),
            'get-attack-counts'        => __( 'attack counts', 'security-ninja' ),
            'run-security-tests'       => __( 'security tests', 'security-ninja' ),
            'get-firewall-details'     => __( 'firewall details', 'security-ninja' ),
            'get-test-fix'             => __( 'how to fix a test', 'security-ninja' ),
            'get-security-score'       => __( 'the security score', 'security-ninja' ),
        );
        $label = ( isset( $labels[$ability_slug] ) ? $labels[$ability_slug] : $ability_slug );
        $client = self::current_mcp_client();
        $raw = array(
            'ability' => self::CATEGORY . '/' . $ability_slug,
        );
        if ( '' !== $client['name'] ) {
            $raw['client_name'] = $client['name'];
        }
        if ( '' !== $client['version'] ) {
            $raw['client_version'] = $client['version'];
        }
        if ( '' !== $client['label'] ) {
            $description = sprintf( 
                /* translators: 1: MCP client name, 2: short label for the ability that was read */
                __( '%1$s read %2$s.', 'security-ninja' ),
                $client['label'],
                $label
             );
        } else {
            $description = sprintf( 
                /* translators: %s: short label for the ability that was read */
                __( 'AI client read %s.', 'security-ninja' ),
                $label
             );
        }
        self::maybe_log_event( 'connected_ai_execute', $description, $raw );
    }

    /**
     * MCP client name from this request, when the client sent one.
     *
     * Uses the session clientInfo from initialize, then request metadata.
     * Does not guess from the HTTP user agent.
     *
     * @return array{name:string,version:string,label:string}
     */
    public static function current_mcp_client() {
        $empty = array(
            'name'    => '',
            'version' => '',
            'label'   => '',
        );
        $info = self::mcp_client_from_session();
        if ( '' === $info['name'] ) {
            $info = self::mcp_client_from_request_body();
        }
        $name = self::sanitize_client_token( $info['name'] );
        if ( '' === $name ) {
            return $empty;
        }
        $version = self::sanitize_client_token( $info['version'] );
        $label = $name;
        if ( '' !== $version ) {
            $label .= ' ' . $version;
        }
        return array(
            'name'    => $name,
            'version' => $version,
            'label'   => $label,
        );
    }

    /**
     * clientInfo stored on the MCP session at initialize.
     *
     * @return array{name:string,version:string}
     */
    private static function mcp_client_from_session() {
        $empty = array(
            'name'    => '',
            'version' => '',
        );
        if ( !class_exists( '\\WP\\MCP\\Transport\\Infrastructure\\SessionManager', false ) ) {
            return $empty;
        }
        $request = self::current_rest_request();
        if ( !$request ) {
            return $empty;
        }
        $session_id = (string) $request->get_header( 'mcp-session-id' );
        if ( '' === $session_id ) {
            $session_id = (string) $request->get_header( 'Mcp-Session-Id' );
        }
        $user_id = get_current_user_id();
        if ( '' === $session_id || $user_id < 1 ) {
            return $empty;
        }
        $session = \WP\MCP\Transport\Infrastructure\SessionManager::get_session( $user_id, $session_id );
        if ( !is_array( $session ) || empty( $session['client_params'] ) || !is_array( $session['client_params'] ) ) {
            return $empty;
        }
        $client = ( isset( $session['client_params']['clientInfo'] ) ? $session['client_params']['clientInfo'] : null );
        if ( is_object( $client ) ) {
            $client = get_object_vars( $client );
        }
        if ( !is_array( $client ) ) {
            return $empty;
        }
        return array(
            'name'    => ( isset( $client['name'] ) ? (string) $client['name'] : '' ),
            'version' => ( isset( $client['version'] ) ? (string) $client['version'] : '' ),
        );
    }

    /**
     * clientInfo on the current JSON-RPC body, including the 2026 metadata key.
     *
     * @return array{name:string,version:string}
     */
    private static function mcp_client_from_request_body() {
        $empty = array(
            'name'    => '',
            'version' => '',
        );
        $request = self::current_rest_request();
        if ( !$request ) {
            return $empty;
        }
        $body = json_decode( (string) $request->get_body(), true );
        if ( !is_array( $body ) ) {
            return $empty;
        }
        $params = ( isset( $body['params'] ) && is_array( $body['params'] ) ? $body['params'] : array() );
        $client = null;
        if ( isset( $params['clientInfo'] ) && is_array( $params['clientInfo'] ) ) {
            $client = $params['clientInfo'];
        } elseif ( isset( $params['_meta']['io.modelcontextprotocol/clientInfo'] ) && is_array( $params['_meta']['io.modelcontextprotocol/clientInfo'] ) ) {
            $client = $params['_meta']['io.modelcontextprotocol/clientInfo'];
        }
        if ( !is_array( $client ) ) {
            return $empty;
        }
        return array(
            'name'    => ( isset( $client['name'] ) ? (string) $client['name'] : '' ),
            'version' => ( isset( $client['version'] ) ? (string) $client['version'] : '' ),
        );
    }

    /**
     * Remember the REST request so ability executes can read MCP client headers.
     *
     * @param mixed            $result  Response to send, or null.
     * @param \WP_REST_Server  $server  Server instance.
     * @param \WP_REST_Request $request Request used to generate the response.
     * @return mixed
     */
    public static function capture_rest_request( $result, $server, $request ) {
        unset($server);
        if ( $request instanceof \WP_REST_Request ) {
            self::$rest_request = $request;
        }
        return $result;
    }

    /**
     * REST request captured for this ability run.
     *
     * @return \WP_REST_Request|null
     */
    private static function current_rest_request() {
        return ( self::$rest_request instanceof \WP_REST_Request ? self::$rest_request : null );
    }

    /**
     * Keep a short client name safe for the Events log.
     *
     * @param string $value Raw client name or version.
     * @return string
     */
    private static function sanitize_client_token( $value ) {
        $value = sanitize_text_field( (string) $value );
        $value = trim( $value );
        if ( '' === $value ) {
            return '';
        }
        if ( function_exists( 'mb_substr' ) ) {
            return mb_substr(
                $value,
                0,
                80,
                'UTF-8'
            );
        }
        return substr( $value, 0, 80 );
    }

    /**
     * Best-effort Events Logger write. Never fatals if Events Logger is off or missing.
     *
     * @param string               $action      Action key.
     * @param string               $description Human description.
     * @param array<string,mixed>  $raw_data    Non-sensitive meta only.
     * @return void
     */
    public static function maybe_log_event( $action, $description, array $raw_data = array() ) {
        $action = sanitize_key( (string) $action );
        if ( '' === $action ) {
            return;
        }
        if ( !class_exists( __NAMESPACE__ . '\\wf_sn_el_modules', false ) ) {
            return;
        }
        if ( !method_exists( __NAMESPACE__ . '\\wf_sn_el_modules', 'log_event' ) ) {
            return;
        }
        wf_sn_el_modules::log_event(
            'security_ninja',
            $action,
            $description,
            $raw_data
        );
    }

    /**
     * Run the free security tests now.
     *
     * @return array|\WP_Error
     */
    public static function execute_run_security_tests() {
        $gate = self::require_execute();
        if ( is_wp_error( $gate ) ) {
            return $gate;
        }
        if ( !class_exists( __NAMESPACE__ . '\\Wf_Sn', false ) || !method_exists( __NAMESPACE__ . '\\Wf_Sn', 'run_all_tests' ) ) {
            return new \WP_Error('secnin_abilities_tests_unavailable', __( 'Security tests are not available on this site.', 'security-ninja' ), array(
                'status' => 500,
            ));
        }
        self::log_execute_event( 'run-security-tests' );
        Wf_Sn::run_all_tests( true );
        Wf_Sn::$test_scores = null;
        $scores = Wf_Sn::return_test_scores();
        if ( !is_array( $scores ) ) {
            $scores = array();
        }
        return self::with_list_meta(
            array(
                'score'   => ( isset( $scores['score'] ) ? (int) $scores['score'] : 0 ),
                'good'    => ( isset( $scores['good'] ) ? (int) $scores['good'] : 0 ),
                'bad'     => ( isset( $scores['bad'] ) ? (int) $scores['bad'] : 0 ),
                'warning' => ( isset( $scores['warning'] ) ? (int) $scores['warning'] : 0 ),
            ),
            'ready',
            time(),
            1,
            1
        );
    }

    /**
     * Failed and warning security tests.
     *
     * @return array|\WP_Error
     */
    public static function execute_get_failed_tests() {
        $gate = self::require_execute();
        if ( is_wp_error( $gate ) ) {
            return $gate;
        }
        self::log_execute_event( 'get-failed-tests' );
        $items = array();
        $rows = self::get_test_rows();
        $scores = self::get_test_score_map();
        $last_run = self::get_tests_last_run();
        foreach ( $rows as $testid => $row ) {
            if ( !is_array( $row ) ) {
                continue;
            }
            $status = ( isset( $row['status'] ) ? (int) $row['status'] : 10 );
            if ( 10 === $status ) {
                continue;
            }
            $tid = sanitize_key( (string) $testid );
            if ( '' === $tid ) {
                continue;
            }
            $title = '';
            $summary = '';
            if ( class_exists( __NAMESPACE__ . '\\Wf_Sn_Test_Descriptions', false ) ) {
                $guidance = Wf_Sn_Test_Descriptions::get_guidance_for_ai( $tid );
                $title = ( isset( $guidance['title'] ) ? (string) $guidance['title'] : '' );
                $summary = ( isset( $guidance['short'] ) ? (string) $guidance['short'] : '' );
            }
            if ( '' === $summary && !empty( $row['msg'] ) ) {
                $summary = (string) $row['msg'];
            }
            $status_label = ( 0 === $status ? 'failed' : 'warning' );
            $items[] = array(
                'testid'  => $tid,
                'status'  => $status_label,
                'title'   => self::sanitize_text_field_value( $title, 160 ),
                'summary' => self::sanitize_ability_summary( $summary, self::SUMMARY_CHARS ),
                '_score'  => ( isset( $scores[$tid] ) ? (int) $scores[$tid] : 0 ),
            );
        }
        usort( $items, static function ( $a, $b ) {
            $rank_a = ( 'failed' === $a['status'] ? 0 : 1 );
            $rank_b = ( 'failed' === $b['status'] ? 0 : 1 );
            if ( $rank_a !== $rank_b ) {
                return $rank_a - $rank_b;
            }
            if ( $a['_score'] !== $b['_score'] ) {
                return $b['_score'] - $a['_score'];
            }
            return strcmp( $a['testid'], $b['testid'] );
        } );
        foreach ( $items as &$item ) {
            unset($item['_score']);
        }
        unset($item);
        $total = count( $items );
        $slice = array_slice( $items, 0, self::LIST_CAP );
        $data_status = ( null === $last_run && 0 === $total ? 'never_run' : 'ready' );
        return self::with_list_meta(
            array(
                'total' => $total,
                'items' => $slice,
            ),
            $data_status,
            $last_run,
            $total,
            count( $slice )
        );
    }

    /**
     * Cached open vulnerabilities only (never forces a scan).
     *
     * @return array|\WP_Error
     */
    public static function execute_get_open_vulnerabilities() {
        $gate = self::require_execute();
        if ( is_wp_error( $gate ) ) {
            return $gate;
        }
        self::log_execute_event( 'get-open-vulnerabilities' );
        $timestamp = (int) get_option( 'wf_sn_vulnerabilities_cache_timestamp', 0 );
        $items = array();
        if ( class_exists( __NAMESPACE__ . '\\Wf_Sn_Vu', false ) ) {
            $data = Wf_Sn_Vu::get_cached_vulnerabilities( true );
            if ( is_array( $data ) ) {
                foreach ( array('plugins', 'themes', 'wordpress') as $type ) {
                    if ( empty( $data[$type] ) || !is_array( $data[$type] ) ) {
                        continue;
                    }
                    foreach ( $data[$type] as $row ) {
                        if ( !is_array( $row ) ) {
                            continue;
                        }
                        $name = ( isset( $row['name'] ) ? (string) $row['name'] : '' );
                        $desc = ( isset( $row['desc'] ) ? (string) $row['desc'] : '' );
                        $fixed = '';
                        if ( !empty( $row['versionEndExcluding'] ) ) {
                            $fixed = (string) $row['versionEndExcluding'];
                        } elseif ( !empty( $row['versionImpact'] ) ) {
                            $fixed = (string) $row['versionImpact'];
                        }
                        $items[] = array(
                            'type'              => $type,
                            'name'              => self::sanitize_text_field_value( $name, 120 ),
                            'title'             => self::sanitize_ability_summary( $desc, 180 ),
                            'severity'          => self::sanitize_text_field_value( ( isset( $row['severity'] ) ? (string) $row['severity'] : '' ), 40 ),
                            'installed_version' => self::sanitize_text_field_value( ( isset( $row['installedVersion'] ) ? (string) $row['installedVersion'] : '' ), 40 ),
                            'fixed_in'          => self::sanitize_text_field_value( $fixed, 40 ),
                            'cve_id'            => self::sanitize_text_field_value( ( isset( $row['CVE_ID'] ) ? (string) $row['CVE_ID'] : '' ), 40 ),
                        );
                    }
                }
            }
        }
        $total = count( $items );
        $slice = array_slice( $items, 0, self::LIST_CAP );
        $data_status = ( $timestamp > 0 ? 'ready' : 'never_run' );
        $last_run = ( $timestamp > 0 ? $timestamp : null );
        return self::with_list_meta(
            array(
                'total' => $total,
                'items' => $slice,
            ),
            $data_status,
            $last_run,
            $total,
            count( $slice )
        );
    }

    /**
     * Core scanner findings.
     *
     * @return array|\WP_Error
     */
    public static function execute_get_core_findings() {
        $gate = self::require_execute();
        if ( is_wp_error( $gate ) ) {
            return $gate;
        }
        self::log_execute_event( 'get-core-findings' );
        if ( !class_exists( __NAMESPACE__ . '\\Wf_Sn_Cs_Utils', false ) ) {
            $utils = WF_SN_PLUGIN_DIR . 'modules/core-scanner/class-wf-sn-cs-utils.php';
            if ( is_readable( $utils ) ) {
                require_once $utils;
            }
        }
        $results = array();
        if ( class_exists( __NAMESPACE__ . '\\Wf_Sn_Cs_Utils', false ) ) {
            $results = Wf_Sn_Cs_Utils::get_scan_results( array() );
        }
        if ( !is_array( $results ) ) {
            $results = array();
        }
        $has_run = class_exists( __NAMESPACE__ . '\\Wf_Sn_Cs_Utils', false ) && Wf_Sn_Cs_Utils::is_valid_results( $results );
        $last_run = ( $has_run && !empty( $results['last_run'] ) ? (int) $results['last_run'] : null );
        $changed = ( isset( $results['changed_bad'] ) && is_array( $results['changed_bad'] ) ? $results['changed_bad'] : array() );
        $missing = ( isset( $results['missing_bad'] ) && is_array( $results['missing_bad'] ) ? $results['missing_bad'] : array() );
        $unknown = ( isset( $results['unknown_bad'] ) && is_array( $results['unknown_bad'] ) ? $results['unknown_bad'] : array() );
        $files = array();
        foreach ( array(
            'modified' => $changed,
            'missing'  => $missing,
            'unknown'  => $unknown,
        ) as $kind => $list ) {
            foreach ( $list as $path ) {
                $path = ( is_string( $path ) ? $path : (string) $path );
                $path = ltrim( str_replace( '\\', '/', $path ), '/' );
                if ( '' === $path ) {
                    continue;
                }
                $files[] = array(
                    'kind' => $kind,
                    'path' => $path,
                );
                if ( count( $files ) >= self::LIST_CAP ) {
                    break 2;
                }
            }
        }
        $total_findings = count( $changed ) + count( $missing ) + count( $unknown );
        return self::with_list_meta(
            array(
                'modified' => count( $changed ),
                'missing'  => count( $missing ),
                'unknown'  => count( $unknown ),
                'files'    => $files,
            ),
            ( $has_run ? 'ready' : 'never_run' ),
            $last_run,
            $total_findings,
            count( $files )
        );
    }

    /**
     * Plain short summary for ability clients (no markup, no long path examples).
     *
     * @param string $text    Raw text.
     * @param int    $max_len Max length (default 400 for AI guidance).
     * @return string
     */
    public static function sanitize_ability_summary( $text, $max_len = self::SUMMARY_CHARS ) {
        $text = html_entity_decode( (string) $text, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
        // Keep Apache directives readable. wp_strip_all_tags() would delete <Files> and <IfModule>.
        $text = preg_replace( '/<(\\/?)(FilesMatch|Files|IfModule|DirectoryMatch|Directory|LimitExcept|Limit)\\b([^>]*)>/i', ' $1$2 $3 ', (string) $text );
        $text = wp_strip_all_tags( $text );
        $text = preg_replace( '/\\s+/', ' ', (string) $text );
        $text = trim( (string) $text );
        return self::truncate_at_sentence( $text, $max_len );
    }

    /**
     * Truncate at a sentence or word boundary when possible.
     *
     * @param string $text    Plain text.
     * @param int    $max_len Max length.
     * @return string
     */
    public static function truncate_at_sentence( $text, $max_len = self::SUMMARY_CHARS ) {
        $text = trim( (string) $text );
        $max_len = max( 20, (int) $max_len );
        $len = ( function_exists( 'mb_strlen' ) ? mb_strlen( $text, 'UTF-8' ) : strlen( $text ) );
        if ( $len <= $max_len ) {
            return $text;
        }
        $example_at = ( function_exists( 'mb_strpos' ) ? mb_strpos(
            $text,
            '.htaccess',
            0,
            'UTF-8'
        ) : strpos( $text, '.htaccess' ) );
        if ( false !== $example_at && $example_at < $max_len && $example_at + 24 > $max_len ) {
            $before = ( function_exists( 'mb_substr' ) ? mb_substr(
                $text,
                0,
                (int) $example_at,
                'UTF-8'
            ) : substr( $text, 0, (int) $example_at ) );
            $before = rtrim( (string) $before, " \t:.-" );
            return $before . ' ' . __( 'The .htaccess example is in the test details in Security Ninja.', 'security-ninja' );
        }
        $cut = ( function_exists( 'mb_substr' ) ? mb_substr(
            $text,
            0,
            $max_len,
            'UTF-8'
        ) : substr( $text, 0, $max_len ) );
        $sentence_ends = array();
        foreach ( array('. ', '! ', '? ') as $mark ) {
            $pos = ( function_exists( 'mb_strrpos' ) ? mb_strrpos(
                $cut,
                $mark,
                0,
                'UTF-8'
            ) : strrpos( $cut, $mark ) );
            if ( false !== $pos && $pos > (int) ($max_len * 0.4) ) {
                $sentence_ends[] = $pos + 1;
            }
        }
        if ( !empty( $sentence_ends ) ) {
            $best = max( $sentence_ends );
            $cut = ( function_exists( 'mb_substr' ) ? mb_substr(
                $cut,
                0,
                $best,
                'UTF-8'
            ) : substr( $cut, 0, $best ) );
            return rtrim( $cut );
        }
        $space = ( function_exists( 'mb_strrpos' ) ? mb_strrpos(
            $cut,
            ' ',
            0,
            'UTF-8'
        ) : strrpos( $cut, ' ' ) );
        if ( false !== $space && $space > (int) ($max_len * 0.5) ) {
            $cut = ( function_exists( 'mb_substr' ) ? mb_substr(
                $cut,
                0,
                $space,
                'UTF-8'
            ) : substr( $cut, 0, $space ) );
        }
        return rtrim( $cut ) . '…';
    }

    /**
     * Strip tags and cap length (hard cut for short fields).
     *
     * @param string $text   Raw text.
     * @param int    $max_len Max length.
     * @return string
     */
    public static function sanitize_text_field_value( $text, $max_len = 160 ) {
        // Decode first so encoded tags cannot survive strip_tags.
        $text = html_entity_decode( (string) $text, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
        $text = wp_strip_all_tags( $text );
        $text = preg_replace( '/\\s+/', ' ', $text );
        $text = trim( (string) $text );
        $max_len = max( 20, (int) $max_len );
        if ( function_exists( 'mb_substr' ) ) {
            if ( mb_strlen( $text, 'UTF-8' ) > $max_len ) {
                $text = mb_substr(
                    $text,
                    0,
                    $max_len,
                    'UTF-8'
                ) . '…';
            }
        } elseif ( strlen( $text ) > $max_len ) {
            $text = substr( $text, 0, $max_len ) . '…';
        }
        return $text;
    }

    /**
     * Score map from security test definitions (higher = more important).
     *
     * @return array<string,int>
     */
    private static function get_test_score_map() {
        $map = array();
        if ( !class_exists( __NAMESPACE__ . '\\Wf_Sn_Tests', false ) ) {
            return $map;
        }
        $defs = Wf_Sn_Tests::return_security_tests();
        if ( !is_array( $defs ) ) {
            return $map;
        }
        foreach ( $defs as $tid => $meta ) {
            if ( !is_array( $meta ) ) {
                continue;
            }
            $map[sanitize_key( (string) $tid )] = ( isset( $meta['score'] ) ? (int) $meta['score'] : 0 );
        }
        return $map;
    }

    /**
     * Last security tests run timestamp, or null.
     *
     * @return int|null
     */
    public static function get_tests_last_run() {
        $results = get_option( 'wf_sn_results', array() );
        if ( is_array( $results ) && !empty( $results['last_run'] ) ) {
            return (int) $results['last_run'];
        }
        return null;
    }

    /**
     * Raw test rows keyed by test id.
     *
     * @return array<string, array<string, mixed>>
     */
    private static function get_test_rows() {
        if ( !class_exists( __NAMESPACE__ . '\\Wf_Sn', false ) ) {
            return array();
        }
        $response = Wf_Sn::get_test_results();
        if ( is_array( $response ) && !empty( $response['test'] ) && is_array( $response['test'] ) ) {
            return $response['test'];
        }
        $results = get_option( 'wf_sn_results', array() );
        if ( is_array( $results ) && !empty( $results['test'] ) && is_array( $results['test'] ) ) {
            return $results['test'];
        }
        return array();
    }

}
