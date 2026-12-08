<?php
/**
 * Free User Render Functions
 *
 * @package Security Ninja
 * @subpackage Free User Experience
 * @author Lars Koudal
 * @since v0.0.1
 * @version v1.0.0 Tuesday, December 7th, 2021.
 */

namespace WPSecurityNinja\Plugin;

/**
 * Handles rendering of free user experience pages for premium features
 */
class Free_Render {

	/**
	 * Renders the events logger page for free users
	 *
	 * @author  Lars Koudal
	 * @since   v0.0.1
	 * @version v1.0.0  Tuesday, December 7th, 2021.
	 * @access  public static
	 * @return  void
	 */
	public static function render_events_logger_page() {
		echo '<div class="submit-test-container">';
		?>
		<div class="fomcont">
			<h3>Events Logger: Track and monitor site activity</h3>

			<img src="<?php echo esc_url( WF_SN_PLUGIN_URL . 'images/event-log.jpg' ); ?>" alt="Track and monitor site activity" class="tabimage">

			<p>
				Keep a detailed record of everything happening on your site with Events Logger. Monitor user logins, file changes, plugin updates, and more to maintain complete visibility over your WordPress installation.
			</p>
			<p>
				Events Logger provides comprehensive logging capabilities that help you track suspicious activity, troubleshoot issues, and maintain compliance requirements. With detailed event records and powerful filtering options, you'll always know what's happening on your site.
			</p>
			<ul>
				<li><strong>Comprehensive Activity Tracking:</strong> Monitor user logins, file modifications, plugin changes, and other critical events automatically.</li>
				<li><strong>Advanced Filtering:</strong> Quickly find specific events using powerful search and filter options to focus on what matters most.</li>
				<li><strong>Detailed Event Information:</strong> Get complete context for each event including user details, timestamps, and related data.</li>
				<li><strong>Export the event log as CSV:</strong> Download logs for external analysis, compliance reporting, or backup purposes.</li>
				<li><strong>Real-Time Monitoring:</strong> Stay informed with immediate logging of all site activities as they happen.</li>
			</ul>
			<p>
				<em>Don't let important activities go unnoticed. Activate Events Logger and maintain complete visibility over your WordPress site.</em>
			</p>
			<p class="fomlink"><a target="_blank" href="<?php echo esc_url( \WPSecurityNinja\Plugin\Utils::generate_sn_web_link( 'events_logger_learn_more', '/events-logger/' ) ); ?>" class="button button-primary" rel="noopener">Learn more</a></p>
		</div>
		<?php
		echo '</div>';
	}

	/**
	 * Renders the cloud firewall page for free users
	 *
	 * @author  Lars Koudal
	 * @since   v0.0.1
	 * @version v1.0.0  Tuesday, December 7th, 2021.
	 * @access  public static
	 * @return  void
	 */
	public static function render_cloudfw_page() {
		echo '<div class="submit-test-container">';
		?>
		<div class="fomcont">
			<h3>Advanced Firewall: Proactive Security for Your Site</h3>

			<img src="<?php echo esc_url( WF_SN_PLUGIN_URL . 'images/firewall.jpg' ); ?>" alt="Scan Core files of WordPress" class="tabimage">

			<p>
				Protect your website and your reputation with Firewall, your always-on security partner. Instantly block hackers, malware, and suspicious activity before they can do any harm. With Firewall, you get peace of mind knowing your site is shielded by both powerful local protection and a constantly evolving global threat database. Enjoy more control, fewer worries, and a safer experience for you and your visitors.
			</p>
			<ul>
				<li><strong>Local Firewall Protection:</strong> Stop threats at the door with real-time monitoring and blocking of suspicious requests, right on your site.</li>
				<li><strong>Global Threat Intelligence:</strong> Benefit from a dynamic database of over 600 million known malicious IP addresses, updated every six hours using data from millions of sites worldwide.</li>
				<li><strong>Login Protection:</strong> Defend your login page with repeated failed login blocking, brute force prevention, and built-in two-factor authentication (2FA) for extra security.</li>
				<li><strong>Country Blocking:</strong> Instantly restrict access from any country to keep your site safe from targeted regions.</li>
				<li><strong>Manual Whitelisting &amp; Blacklisting:</strong> Take full control by manually allowing or blocking specific IP addresses as needed.</li>
				<li><strong>Custom Block Responses:</strong> Show a personalized message to blocked visitors or redirect them to any URL you choose.</li>
			</ul>
			<p>
				<em>Give your site the proactive protection it deserves. Activate Firewall and stay one step ahead of online threats.</em>
			</p>

			<p class="fomlink"><a target="_blank" href="<?php echo esc_url( \WPSecurityNinja\Plugin\Utils::generate_sn_web_link( 'firewall_learn_more', '/cloud-firewall/' ) ); ?>" class="button button-primary" rel="noopener">Learn more</a></p>
		</div>
		<?php
		echo '</div>';
	}

	/**
	 * Renders the malware scanner page for free users
	 *
	 * @author  Lars Koudal
	 * @since   v0.0.1
	 * @version v1.0.0  Tuesday, December 7th, 2021.
	 * @access  public static
	 * @return  void
	 */
	public static function render_malware_page() {
		?>
		<div class="sncard settings-card">
			<h2><span class="dashicons dashicons-shield"></span>Malware</h2>
			<p>Scan your site for malicious code and known attack signatures.</p>
			<div class="sncard infobox">
				<div class="inner">
					<h3><?php esc_html_e( 'Check the rest of the files for malware', 'security-ninja' ); ?></h3>
					<p><?php esc_html_e( 'Free includes the security tests and the Core Scanner. Pro adds a malware scanner for the other files on the site.', 'security-ninja' ); ?></p>
					<ul style="list-style: disc; margin-left: 20px; margin-top: 10px;">
						<li><?php esc_html_e( 'Scan the site for malicious code and known attack signatures', 'security-ninja' ); ?></li>
						<li><?php esc_html_e( 'Check plugin files for unauthorized changes', 'security-ninja' ); ?></li>
						<li><?php esc_html_e( 'Exclude trusted paths to cut down false positives', 'security-ninja' ); ?></li>
					</ul>
					<p style="margin-top: 15px;">
						<a href="<?php echo esc_url( Utils::generate_sn_web_link( 'malware_upgrade', '/upgrade/' ) ); ?>" class="wf-sn-button button button-primary button-small" target="_blank" rel="noopener"><?php esc_html_e( 'Upgrade to Pro', 'security-ninja' ); ?></a>
					</p>
				</div>
			</div>
		</div>
		<?php
	}

	/**
	 * Renders the scheduled scanner page for free users
	 *
	 * @author  Lars Koudal
	 * @since   v0.0.1
	 * @version v1.0.0  Tuesday, December 7th, 2021.
	 * @access  public static
	 * @return  void
	 */
	public static function render_scheduled_scanner_page() {
		?>
		<div class="sncard settings-card">
			<h2><span class="dashicons dashicons-backup"></span><?php esc_html_e( 'Scheduled scans', 'security-ninja' ); ?> <span class="sn-pro-badge"><?php esc_html_e( 'Pro', 'security-ninja' ); ?></span></h2>
			<p><?php esc_html_e( 'Run security scans on a schedule and receive email reports.', 'security-ninja' ); ?></p>
			<div class="sncard infobox">
				<div class="inner">
					<h3><?php esc_html_e( 'Let the scans run while you are away', 'security-ninja' ); ?></h3>
					<p><?php esc_html_e( 'Set a schedule once, then get the findings by email. No need to keep the page open.', 'security-ninja' ); ?></p>
					<ul style="list-style: disc; margin-left: 20px; margin-top: 10px;">
						<li><?php esc_html_e( 'Run Security Tests, Core Scanner and Malware Scanner on one schedule', 'security-ninja' ); ?></li>
						<li><?php esc_html_e( 'Choose how often it runs, twice daily is recommended', 'security-ninja' ); ?></li>
						<li><?php esc_html_e( 'Get the report by email, with the scan running in the background', 'security-ninja' ); ?></li>
					</ul>
					<p style="margin-top: 15px;">
						<a href="<?php echo esc_url( Utils::generate_sn_web_link( 'scheduler_upgrade', '/upgrade/' ) ); ?>" class="wf-sn-button button button-primary button-small" target="_blank" rel="noopener"><?php esc_html_e( 'Upgrade to Pro', 'security-ninja' ); ?></a>
					</p>
				</div>
			</div>
		</div>
		<?php
	}
}
