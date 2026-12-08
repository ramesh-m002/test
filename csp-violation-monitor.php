<?php
/**
 * Plugin Name: CSP Violation Monitor
 * Description: Adds Content Security Policy reporting, stores violation reports, and alerts administrators when violations spike.
 * Version: 1.0.0
 * Author: Site Administrator
 * License: GPL-2.0-or-later
 * Text Domain: csp-violation-monitor
 */

if (!defined('ABSPATH')) {
    exit;
}

final class CSP_Violation_Monitor {
    const VERSION = '1.0.0';
    const OPTION = 'cspvm_settings';
    const REST_NAMESPACE = 'csp-monitor/v1';
    const REST_ROUTE = '/report';

    private static $instance = null;

    public static function instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {
        add_action('rest_api_init', array($this, 'register_rest_route'));
        add_action('send_headers', array($this, 'send_csp_headers'));
        add_action('admin_menu', array($this, 'admin_menu'));
        add_action('admin_init', array($this, 'register_settings'));
        add_action('cspvm_daily_cleanup', array($this, 'cleanup_reports'));
    }

    public static function activate() {
        global $wpdb;
        $table = $wpdb->prefix . 'cspvm_reports';
        $charset = $wpdb->get_charset_collate();
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $sql = "CREATE TABLE $table (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            created_at datetime NOT NULL,
            document_uri text NULL,
            violated_directive varchar(255) NULL,
            effective_directive varchar(255) NULL,
            blocked_uri text NULL,
            source_file text NULL,
            line_number bigint(20) unsigned NULL,
            column_number bigint(20) unsigned NULL,
            disposition varchar(40) NULL,
            user_agent text NULL,
            raw_report longtext NULL,
            PRIMARY KEY  (id),
            KEY created_at (created_at)
        ) $charset;";
        dbDelta($sql);

        if (!get_option(self::OPTION)) {
            add_option(self::OPTION, array(
                'enabled' => 0,
                'mode' => 'report-only',
                'policy' => "default-src 'self'; object-src 'none'; base-uri 'self'",
                'email' => get_option('admin_email'),
                'threshold' => 20,
                'retention' => 30,
            ));
        }

        if (!wp_next_scheduled('cspvm_daily_cleanup')) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'cspvm_daily_cleanup');
        }
    }

    public static function deactivate() {
        wp_clear_scheduled_hook('cspvm_daily_cleanup');
    }

    private function settings() {
        $defaults = array(
            'enabled' => 0,
            'mode' => 'report-only',
            'policy' => "default-src 'self'; object-src 'none'; base-uri 'self'",
            'email' => get_option('admin_email'),
            'threshold' => 20,
            'retention' => 30,
        );
        return wp_parse_args(get_option(self::OPTION, array()), $defaults);
    }

    public function register_rest_route() {
        register_rest_route(self::REST_NAMESPACE, self::REST_ROUTE, array(
            'methods' => 'POST',
            'callback' => array($this, 'receive_report'),
            'permission_callback' => '__return_true',
        ));
    }

    public function send_csp_headers() {
        $settings = $this->settings();
        if (empty($settings['enabled']) || headers_sent()) {
            return;
        }

        $endpoint = esc_url_raw(rest_url(self::REST_NAMESPACE . self::REST_ROUTE));
        $policy = trim((string) $settings['policy']);
        if ($policy === '') {
            return;
        }

        // Add reporting directives unless the site owner has supplied them already.
        if (stripos($policy, 'report-uri') === false) {
            $policy = rtrim($policy, " ;") . '; report-uri ' . $endpoint;
        }
        if (stripos($policy, 'report-to') === false) {
            $policy = rtrim($policy, " ;") . '; report-to csp-endpoint';
        }

        header('Reporting-Endpoints: csp-endpoint="' . str_replace('"', '', $endpoint) . '"', false);
        $header_name = ($settings['mode'] === 'enforce') ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only';
        header($header_name . ': ' . $policy, false);
    }

    public function receive_report(WP_REST_Request $request) {
        $raw = $request->get_body();
        if (strlen($raw) > 65536) {
            return new WP_Error('cspvm_payload_too_large', 'Report payload is too large.', array('status' => 413));
        }

        $data = json_decode($raw, true);
        if (!is_array($data)) {
            return new WP_Error('cspvm_invalid_json', 'A JSON report is required.', array('status' => 400));
        }

        // Reporting API sends an array of report objects; report-uri commonly sends one object.
        $items = (isset($data[0]) && is_array($data[0])) ? $data : array($data);
        global $wpdb;
        $table = $wpdb->prefix . 'cspvm_reports';
        $saved = 0;

        foreach ($items as $item) {
            if (!is_array($item)) {
                continue;
            }
            if (isset($item['csp-report']) && is_array($item['csp-report'])) {
                $report = $item['csp-report'];
            } elseif (isset($item['body']) && is_array($item['body'])) {
                $report = $item['body'];
            } else {
                $report = $item;
            }

            $get = function($keys) use ($report) {
                foreach ($keys as $key) {
                    if (isset($report[$key]) && is_scalar($report[$key])) {
                        return (string) $report[$key];
                    }
                }
                return '';
            };

            $result = $wpdb->insert($table, array(
                'created_at' => current_time('mysql', true),
                'document_uri' => sanitize_text_field($get(array('document-uri', 'documentURL', 'documentUrl'))),
                'violated_directive' => sanitize_text_field($get(array('violated-directive', 'violatedDirective'))),
                'effective_directive' => sanitize_text_field($get(array('effective-directive', 'effectiveDirective'))),
                'blocked_uri' => sanitize_text_field($get(array('blocked-uri', 'blockedURL', 'blockedUrl'))),
                'source_file' => esc_url_raw($get(array('source-file', 'sourceFile'))),
                'line_number' => absint($get(array('line-number', 'lineNumber'))) ?: null,
                'column_number' => absint($get(array('column-number', 'columnNumber'))) ?: null,
                'disposition' => sanitize_text_field($get(array('disposition'))),
                'user_agent' => sanitize_text_field($request->get_header('user_agent')),
                'raw_report' => wp_json_encode($item),
            ));
            if ($result !== false) {
                $saved++;
            }
        }

        if ($saved > 0) {
            $this->maybe_send_alert();
        }

        return new WP_REST_Response(array('received' => true, 'saved' => $saved), 202);
    }

    private function maybe_send_alert() {
        $settings = $this->settings();
        $threshold = max(1, absint($settings['threshold']));
        $since = gmdate('Y-m-d H:i:s', time() - 5 * MINUTE_IN_SECONDS);
        global $wpdb;
        $table = $wpdb->prefix . 'cspvm_reports';
        $count = (int) $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM $table WHERE created_at >= %s", $since
        ));

        if ($count < $threshold || get_transient('cspvm_alert_sent')) {
            return;
        }

        $to = sanitize_email($settings['email']);
        if (!$to || !is_email($to)) {
            return;
        }

        $subject = sprintf('[%s] CSP violation spike detected', wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES));
        $message = sprintf(
            "The website received %d CSP violation reports in the last 5 minutes.\n\nReview the CSP Violation Monitor page in WordPress Admin.",
            $count
        );
        wp_mail($to, $subject, $message);
        set_transient('cspvm_alert_sent', 1, 15 * MINUTE_IN_SECONDS);
    }

    public function cleanup_reports() {
        $settings = $this->settings();
        $days = max(1, min(365, absint($settings['retention'])));
        global $wpdb;
        $table = $wpdb->prefix . 'cspvm_reports';
        $cutoff = gmdate('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS));
        $wpdb->query($wpdb->prepare("DELETE FROM $table WHERE created_at < %s", $cutoff));
    }

    public function admin_menu() {
        add_menu_page(
            'CSP Violation Monitor',
            'CSP Monitor',
            'manage_options',
            'cspvm',
            array($this, 'render_reports_page'),
            'dashicons-shield',
            80
        );
        add_submenu_page('cspvm', 'CSP Settings', 'Settings', 'manage_options', 'cspvm-settings', array($this, 'render_settings_page'));
    }

    public function register_settings() {
        register_setting('cspvm_settings_group', self::OPTION, array($this, 'sanitize_settings'));
    }

    public function sanitize_settings($input) {
        $clean = array();
        $clean['enabled'] = !empty($input['enabled']) ? 1 : 0;
        $clean['mode'] = (isset($input['mode']) && $input['mode'] === 'enforce') ? 'enforce' : 'report-only';
        $clean['policy'] = isset($input['policy']) ? sanitize_textarea_field($input['policy']) : '';
        $clean['email'] = isset($input['email']) ? sanitize_email($input['email']) : get_option('admin_email');
        if (!is_email($clean['email'])) {
            $clean['email'] = get_option('admin_email');
        }
        $clean['threshold'] = isset($input['threshold']) ? max(1, min(10000, absint($input['threshold']))) : 20;
        $clean['retention'] = isset($input['retention']) ? max(1, min(365, absint($input['retention']))) : 30;
        return $clean;
    }

    public function render_settings_page() {
        if (!current_user_can('manage_options')) {
            return;
        }
        $s = $this->settings();
        $endpoint = rest_url(self::REST_NAMESPACE . self::REST_ROUTE);
        ?>
        <div class="wrap">
            <h1>CSP Violation Monitor Settings</h1>
            <p>Configure CSP reporting. Start in Report-Only mode, review reports, and move to Enforce only after validating your policy.</p>
            <form method="post" action="options.php">
                <?php settings_fields('cspvm_settings_group'); ?>
                <table class="form-table" role="presentation">
                    <tr>
                        <th scope="row">Enable CSP response header</th>
                        <td><label><input type="checkbox" name="<?php echo esc_attr(self::OPTION); ?>[enabled]" value="1" <?php checked($s['enabled'], 1); ?>> Enable</label></td>
                    </tr>
                    <tr>
                        <th scope="row">Header mode</th>
                        <td>
                            <select name="<?php echo esc_attr(self::OPTION); ?>[mode]">
                                <option value="report-only" <?php selected($s['mode'], 'report-only'); ?>>Report-Only (recommended initially)</option>
                                <option value="enforce" <?php selected($s['mode'], 'enforce'); ?>>Enforce</option>
                            </select>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="cspvm-policy">CSP policy</label></th>
                        <td>
                            <textarea id="cspvm-policy" class="large-text code" rows="5" name="<?php echo esc_attr(self::OPTION); ?>[policy]"><?php echo esc_textarea($s['policy']); ?></textarea>
                            <p class="description">Enter directives separated by semicolons. The plugin adds report-uri and report-to directives automatically if missing. Test carefully before enabling enforcement.</p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">Report endpoint</th>
                        <td><code><?php echo esc_html($endpoint); ?></code><p class="description">Accepts legacy report-uri and Reporting API JSON reports.</p></td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="cspvm-email">Alert email</label></th>
                        <td><input id="cspvm-email" type="email" class="regular-text" name="<?php echo esc_attr(self::OPTION); ?>[email]" value="<?php echo esc_attr($s['email']); ?>"></td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="cspvm-threshold">Alert threshold</label></th>
                        <td><input id="cspvm-threshold" type="number" min="1" max="10000" name="<?php echo esc_attr(self::OPTION); ?>[threshold]" value="<?php echo esc_attr($s['threshold']); ?>"> reports in 5 minutes</td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="cspvm-retention">Log retention</label></th>
                        <td><input id="cspvm-retention" type="number" min="1" max="365" name="<?php echo esc_attr(self::OPTION); ?>[retention]" value="<?php echo esc_attr($s['retention']); ?>"> days</td>
                    </tr>
                </table>
                <?php submit_button(); ?>
            </form>
        </div>
        <?php
    }

    public function render_reports_page() {
        if (!current_user_can('manage_options')) {
            return;
        }
        global $wpdb;
        $table = $wpdb->prefix . 'cspvm_reports';
        $page = isset($_GET['paged']) ? max(1, absint($_GET['paged'])) : 1;
        $per_page = 25;
        $offset = ($page - 1) * $per_page;
        $total = (int) $wpdb->get_var("SELECT COUNT(*) FROM $table");
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM $table ORDER BY created_at DESC LIMIT %d OFFSET %d",
            $per_page, $offset
        ));
        ?>
        <div class="wrap">
            <h1>CSP Violation Reports</h1>
            <p>Reports received by the site's CSP endpoint. This page shows the newest 25 reports per page.</p>
            <p><strong>Total reports:</strong> <?php echo esc_html(number_format_i18n($total)); ?></p>
            <table class="widefat striped">
                <thead><tr>
                    <th>Date (UTC)</th><th>Violated / effective directive</th><th>Blocked URI</th><th>Page</th><th>Disposition</th><th>Source</th>
                </tr></thead>
                <tbody>
                <?php if ($rows) : foreach ($rows as $row) : ?>
                    <tr>
                        <td><?php echo esc_html($row->created_at); ?></td>
                        <td><?php echo esc_html($row->violated_directive ?: $row->effective_directive); ?></td>
                        <td style="max-width:220px;overflow-wrap:anywhere"><?php echo esc_html($row->blocked_uri); ?></td>
                        <td style="max-width:220px;overflow-wrap:anywhere"><?php echo esc_html($row->document_uri); ?></td>
                        <td><?php echo esc_html($row->disposition); ?></td>
                        <td><?php echo esc_html($row->source_file); ?><?php if ($row->line_number) : ?>:<?php echo esc_html($row->line_number); ?><?php endif; ?></td>
                    </tr>
                <?php endforeach; else : ?>
                    <tr><td colspan="6">No CSP reports have been received yet.</td></tr>
                <?php endif; ?>
                </tbody>
            </table>
            <?php
            $pages = (int) ceil($total / $per_page);
            if ($pages > 1) {
                echo '<div class="tablenav"><div class="tablenav-pages">';
                echo wp_kses_post(paginate_links(array(
                    'base' => add_query_arg('paged', '%#%'),
                    'format' => '',
                    'current' => $page,
                    'total' => $pages,
                )));
                echo '</div></div>';
            }
            ?>
            <p><a href="<?php echo esc_url(admin_url('admin.php?page=cspvm-settings')); ?>">Configure CSP reporting and alerts</a></p>
        </div>
        <?php
    }
}

register_activation_hook(__FILE__, array('CSP_Violation_Monitor', 'activate'));
register_deactivation_hook(__FILE__, array('CSP_Violation_Monitor', 'deactivate'));
CSP_Violation_Monitor::instance();
