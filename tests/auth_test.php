<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

namespace auth_relogin;

use auth_plugin_relogin;

defined('MOODLE_INTERNAL') || die();

global $CFG;
require_once($CFG->dirroot . '/auth/relogin/auth.php');

/**
 * Unit tests for the relogin authentication plugin class.
 *
 * @package    auth_relogin
 * @category   test
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \auth_plugin_relogin
 */
final class auth_test extends \advanced_testcase {
    /** @var auth_plugin_relogin The plugin under test. */
    private $auth;

    /**
     * Enable the plugin and start from a clean cookie jar and no user.
     *
     * @return void
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        $_COOKIE = [];
        set_config('auth', 'relogin');
        $this->setUser(0);
        $this->auth = new auth_plugin_relogin();
    }

    /**
     * Clean up the cookie jar and the observers.
     *
     * @return void
     */
    protected function tearDown(): void {
        $_COOKIE = [];
        \core\event\manager::phpunit_reset();
        parent::tearDown();
    }

    /**
     * Insert a row in the sessions table.
     *
     * @param int $userid
     * @param int|null $timemodified
     * @return string The session id.
     */
    private function add_session(int $userid, ?int $timemodified = null): string {
        global $DB;
        $sid = md5(random_string());
        $DB->insert_record('sessions', (object) [
            'state' => 0,
            'sid' => $sid,
            'userid' => $userid,
            'sessdata' => null,
            'timecreated' => time(),
            'timemodified' => $timemodified ?? time(),
            'firstip' => '127.0.0.1',
            'lastip' => '127.0.0.1',
        ]);
        $this->add_session_file($sid);
        return $sid;
    }

    /**
     * Older Moodle versions use the file session handler in PHPUnit, which needs the session file to exist.
     *
     * @param string $sid
     * @return void
     */
    private function add_session_file(string $sid): void {
        global $CFG;
        if (ltrim(\core\session\manager::get_handler_class(), '\\') !== 'core\session\file') {
            return;
        }
        $dir = !empty($CFG->session_file_save_path) ? $CFG->session_file_save_path : $CFG->dataroot . '/sessions';
        check_dir_exists($dir);
        touch($dir . '/sess_' . $sid);
    }

    /**
     * Turn on the standard log store so logout events can be found.
     *
     * @return void
     */
    private function enable_logstore(): void {
        // On databases where tests are reset by a rollback (PostgreSQL), the log store keeps events
        // until the transaction ends, so they would never be found.
        $this->preventResetByRollback();
        set_config('enabled_stores', 'logstore_standard', 'tool_log');
        set_config('buffersize', 0, 'logstore_standard');
        set_config('logguests', 1, 'logstore_standard');
        get_log_manager(true);
    }

    /**
     * Log that the user logged out from a session.
     *
     * @param int $userid
     * @param string $sid
     * @return void
     */
    private function log_logout(int $userid, string $sid): void {
        \core\event\user_loggedout::create([
            'userid' => $userid,
            'objectid' => $userid,
            'other' => ['sessionid' => $sid],
        ])->trigger();
    }

    /**
     * Data provider: whether the user is valid is decided by the user record.
     *
     * @return array
     */
    public static function invalid_user_provider(): array {
        return [
            'null' => [null],
            'false' => [false],
            'empty object' => [new \stdClass()],
            'zero id' => [(object) ['id' => 0]],
        ];
    }

    /**
     * Nothing or nobody is not a valid user.
     *
     * @dataProvider invalid_user_provider
     * @param mixed $user
     * @return void
     */
    public function test_is_valid_user_empty_values($user): void {
        $this->assertFalse(auth_plugin_relogin::is_valid_user($user));
    }

    /**
     * Normal users and admins are valid, guest, deleted, suspended and system users are not.
     *
     * @return void
     */
    public function test_is_valid_user(): void {
        global $DB;

        $user = $this->getDataGenerator()->create_user();
        $this->assertTrue(auth_plugin_relogin::is_valid_user($DB->get_record('user', ['id' => $user->id])));

        $this->assertTrue(auth_plugin_relogin::is_valid_user(get_admin()));

        $this->assertFalse(auth_plugin_relogin::is_valid_user(guest_user()));

        $suspended = $this->getDataGenerator()->create_user(['suspended' => 1]);
        $this->assertFalse(auth_plugin_relogin::is_valid_user($DB->get_record('user', ['id' => $suspended->id])));

        $deleted = $this->getDataGenerator()->create_user(['deleted' => 1]);
        $this->assertFalse(auth_plugin_relogin::is_valid_user($DB->get_record('user', ['id' => $deleted->id])));

        $this->assertFalse(auth_plugin_relogin::is_valid_user(\core_user::get_noreply_user()));

        // An id that is not in the database.
        $this->assertFalse(auth_plugin_relogin::is_valid_user((object) ['id' => 987654321]));
    }

    /**
     * Unconfirmed users cannot be logged in again.
     *
     * @return void
     */
    public function test_can_relogin_unconfirmed(): void {
        global $DB;
        $user = $this->getDataGenerator()->create_user(['confirmed' => 0]);
        $this->assertFalse(auth_plugin_relogin::can_relogin($DB->get_record('user', ['id' => $user->id])));
    }

    /**
     * Users of the nologin method cannot be logged in again.
     *
     * @return void
     */
    public function test_can_relogin_nologin(): void {
        global $DB;
        $user = $this->getDataGenerator()->create_user(['auth' => 'nologin']);
        $this->assertFalse(auth_plugin_relogin::can_relogin($DB->get_record('user', ['id' => $user->id])));
    }

    /**
     * Users of an authentication method that is not enabled cannot be logged in again.
     *
     * @return void
     */
    public function test_can_relogin_disabled_method(): void {
        global $DB;
        $user = $this->getDataGenerator()->create_user(['auth' => 'email']);
        $this->assertFalse(is_enabled_auth('email'));
        $this->assertFalse(auth_plugin_relogin::can_relogin($DB->get_record('user', ['id' => $user->id])));

        // Once enabled, the user is allowed.
        set_config('auth', 'relogin,email');
        $this->assertTrue(auth_plugin_relogin::can_relogin($DB->get_record('user', ['id' => $user->id])));
    }

    /**
     * Confirmed users of the manual method are allowed, suspended ones are not.
     *
     * @return void
     */
    public function test_can_relogin_manual(): void {
        global $DB;
        $user = $this->getDataGenerator()->create_user();
        $this->assertTrue(auth_plugin_relogin::can_relogin($DB->get_record('user', ['id' => $user->id])));

        $suspended = $this->getDataGenerator()->create_user(['suspended' => 1]);
        $this->assertFalse(auth_plugin_relogin::can_relogin($DB->get_record('user', ['id' => $suspended->id])));
    }

    /**
     * The plugin does not offer any of the usual authentication features.
     *
     * @return void
     */
    public function test_capability_flags(): void {
        $this->assertFalse($this->auth->user_login('someone', 'password'));
        $this->assertFalse($this->auth->can_change_password());
        $this->assertFalse($this->auth->can_edit_profile());
        $this->assertFalse($this->auth->is_internal());
        $this->assertFalse($this->auth->prevent_local_passwords());
        $this->assertFalse($this->auth->is_synchronised_with_external());
        $this->assertFalse($this->auth->can_reset_password());
        $this->assertFalse($this->auth->can_signup());
        $this->assertFalse($this->auth->can_confirm());
        $this->assertFalse($this->auth->can_be_manually_set());
        $this->assertSame('relogin', $this->auth->authtype);
    }

    /**
     * The deprecated name helper gives the same name as the cookie class.
     *
     * @return void
     */
    public function test_get_relogin_cookies_name(): void {
        $this->assertSame(cookie::get_name(), auth_plugin_relogin::get_relogin_cookies_name());
    }

    /**
     * Without cookies nobody is found.
     *
     * @return void
     */
    public function test_get_user_by_cookies_no_cookies(): void {
        $this->assertNull(auth_plugin_relogin::get_user_by_cookies());
    }

    /**
     * A cookie with an unknown session id finds nobody.
     *
     * @return void
     */
    public function test_get_user_by_cookies_unknown_sid(): void {
        $_COOKIE[cookie::get_name()] = md5('unknown' . random_string());
        $this->assertNull(auth_plugin_relogin::get_user_by_cookies());
    }

    /**
     * A non string cookie value is ignored.
     *
     * @return void
     */
    public function test_get_user_by_cookies_ignores_arrays(): void {
        $_COOKIE[cookie::get_name()] = ['a', 'b'];
        $this->assertNull(auth_plugin_relogin::get_user_by_cookies());
    }

    /**
     * The relogin cookie finds the user of a stored session.
     *
     * @return void
     */
    public function test_get_user_by_cookies_relogin_cookie(): void {
        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id);
        $_COOKIE[cookie::get_name()] = $sid;

        $found = auth_plugin_relogin::get_user_by_cookies();

        $this->assertIsArray($found);
        $this->assertEquals($user->id, $found[0]->id);
        $this->assertSame($sid, $found[1]);
    }

    /**
     * The Moodle session cookie finds the user of a stored session too.
     *
     * @return void
     */
    public function test_get_user_by_cookies_session_cookie(): void {
        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id);
        $_COOKIE[cookie::get_session_cookie_name()] = $sid;

        $found = auth_plugin_relogin::get_user_by_cookies();

        $this->assertIsArray($found);
        $this->assertEquals($user->id, $found[0]->id);
        $this->assertSame($sid, $found[1]);
    }

    /**
     * When the relogin cookie is stale the session cookie can still be used.
     *
     * @return void
     */
    public function test_get_user_by_cookies_falls_back_to_second_cookie(): void {
        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id);
        $_COOKIE[cookie::get_name()] = md5('stale' . random_string());
        $_COOKIE[cookie::get_session_cookie_name()] = $sid;

        $found = auth_plugin_relogin::get_user_by_cookies();

        $this->assertIsArray($found);
        $this->assertSame($sid, $found[1]);
    }

    /**
     * Both cookies holding the same session id is fine.
     *
     * @return void
     */
    public function test_get_user_by_cookies_same_sid_in_both_cookies(): void {
        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id);
        $_COOKIE[cookie::get_name()] = $sid;
        $_COOKIE[cookie::get_session_cookie_name()] = $sid;

        $found = auth_plugin_relogin::get_user_by_cookies();

        $this->assertIsArray($found);
        $this->assertEquals($user->id, $found[0]->id);
        $this->assertSame($sid, $found[1]);
    }

    /**
     * The session of a suspended user is not accepted.
     *
     * @return void
     */
    public function test_get_user_by_cookies_suspended_user(): void {
        $user = $this->getDataGenerator()->create_user(['suspended' => 1]);
        $_COOKIE[cookie::get_name()] = $this->add_session($user->id);
        $this->assertNull(auth_plugin_relogin::get_user_by_cookies());
    }

    /**
     * A session without a user is not accepted.
     *
     * @return void
     */
    public function test_get_user_by_cookies_session_without_user(): void {
        $_COOKIE[cookie::get_name()] = $this->add_session(0);
        $this->assertNull(auth_plugin_relogin::get_user_by_cookies());
    }

    /**
     * A session that timed out is not accepted.
     *
     * @return void
     */
    public function test_get_user_by_cookies_timed_out_session(): void {
        global $CFG;
        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id, time() - $CFG->sessiontimeout - 100);
        $_COOKIE[cookie::get_name()] = $sid;
        $this->assertNull(auth_plugin_relogin::get_user_by_cookies());
    }

    /**
     * A valid cookie logs the user in and triggers the events.
     *
     * @return void
     */
    public function test_relogin_from_cookies_logs_in(): void {
        global $DB, $USER;

        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id);
        $_COOKIE[cookie::get_name()] = $sid;
        $this->assertEmpty($USER->id);

        $sink = $this->redirectEvents();
        $result = @$this->auth->relogin_from_cookies();
        $events = $sink->get_events();
        $sink->close();

        $this->assertTrue($result);
        $this->assertEquals($user->id, $USER->id);
        $this->assertTrue(isloggedin());

        $relogged = array_filter($events, static function ($event) {
            return $event instanceof \auth_relogin\event\user_relogged_in;
        });
        $this->assertCount(1, $relogged);
        $relogged = reset($relogged);
        $this->assertEquals($user->id, $relogged->userid);
        $this->assertEquals($user->id, $relogged->objectid);

        $loggedin = array_filter($events, static function ($event) {
            return $event instanceof \core\event\user_loggedin;
        });
        $this->assertCount(1, $loggedin);
        $loggedin = reset($loggedin);
        $this->assertEquals($user->id, $loggedin->userid);
        $this->assertSame('auth_relogin', $loggedin->other['extrauserinfo']['method']);

        // The old session is destroyed, the user now has the new one.
        $this->assertFalse($DB->record_exists('sessions', ['sid' => $sid]));
    }

    /**
     * The time out flag of the previous session is cleared.
     *
     * @return void
     */
    public function test_relogin_from_cookies_clears_timeout_flag(): void {
        global $SESSION;

        $user = $this->getDataGenerator()->create_user();
        $_COOKIE[cookie::get_name()] = $this->add_session($user->id);
        $SESSION->has_timed_out = true;

        $this->assertTrue(@$this->auth->relogin_from_cookies());
        // Not assertObjectNotHasProperty(): older PHPUnit versions (Moodle 4.1) do not have it.
        $this->assertFalse(property_exists($SESSION, 'has_timed_out'));
    }

    /**
     * A multi-factor authentication pass of the previous session is never carried over, MFA asks again.
     *
     * @return void
     */
    public function test_relogin_from_cookies_clears_mfa_pass(): void {
        global $SESSION;

        $user = $this->getDataGenerator()->create_user();
        $_COOKIE[cookie::get_name()] = $this->add_session($user->id);
        $SESSION->tool_mfa_authenticated = true;

        $this->assertTrue(@$this->auth->relogin_from_cookies());
        $this->assertEmpty($SESSION->tool_mfa_authenticated ?? null);
    }

    /**
     * Without a cookie nobody is logged in.
     *
     * @return void
     */
    public function test_relogin_from_cookies_no_cookie(): void {
        global $USER;
        $this->assertFalse($this->auth->relogin_from_cookies());
        $this->assertEmpty($USER->id);
    }

    /**
     * A suspended user is not logged in again.
     *
     * @return void
     */
    public function test_relogin_from_cookies_suspended_user(): void {
        global $USER;
        $user = $this->getDataGenerator()->create_user();
        $_COOKIE[cookie::get_name()] = $this->add_session($user->id);
        $this->suspend_user($user->id);

        $this->assertFalse($this->auth->relogin_from_cookies());
        $this->assertEmpty($USER->id);
    }

    /**
     * Mark a user as suspended.
     *
     * @param int $userid
     * @return void
     */
    private function suspend_user(int $userid): void {
        global $DB;
        $DB->set_field('user', 'suspended', 1, ['id' => $userid]);
    }

    /**
     * A user of the nologin method is not logged in again.
     *
     * @return void
     */
    public function test_relogin_from_cookies_nologin_user(): void {
        global $USER;
        $user = $this->getDataGenerator()->create_user(['auth' => 'nologin']);
        $_COOKIE[cookie::get_name()] = $this->add_session($user->id);

        $this->assertFalse($this->auth->relogin_from_cookies());
        $this->assertEmpty($USER->id);
    }

    /**
     * A user that logged out from the session is not logged in again.
     *
     * @return void
     */
    public function test_relogin_from_cookies_logged_out_session(): void {
        global $USER;

        $this->enable_logstore();
        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id);
        $_COOKIE[cookie::get_name()] = $sid;
        $this->log_logout($user->id, $sid);
        $this->assertTrue(auth_plugin_relogin::logged_out_from_session($user->id, $sid));

        $this->assertFalse($this->auth->relogin_from_cookies());
        $this->assertDebuggingCalled('Relogin cookie was not deleted properly after logging out.');
        $this->assertEmpty($USER->id);
    }

    /**
     * Logging out from another session does not block this one.
     *
     * @return void
     */
    public function test_relogin_from_cookies_logout_of_other_session(): void {
        global $USER;

        $this->enable_logstore();
        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id);
        $_COOKIE[cookie::get_name()] = $sid;
        $this->log_logout($user->id, md5('another' . random_string()));
        $this->assertFalse(auth_plugin_relogin::logged_out_from_session($user->id, $sid));

        $this->assertTrue(@$this->auth->relogin_from_cookies());
        $this->assertEquals($user->id, $USER->id);
    }

    /**
     * A logout older than the cookie lifetime is not taken into account.
     *
     * @return void
     */
    public function test_relogin_from_cookies_old_logout_is_ignored(): void {
        global $DB, $USER;

        $this->enable_logstore();
        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id);
        $_COOKIE[cookie::get_name()] = $sid;
        $this->log_logout($user->id, $sid);
        $DB->set_field('logstore_standard_log', 'timecreated', time() - cookie::get_lifetime() - 100, [
            'action' => 'loggedout',
            'userid' => $user->id,
        ]);
        $this->assertFalse(auth_plugin_relogin::logged_out_from_session($user->id, $sid));

        $this->assertTrue(@$this->auth->relogin_from_cookies());
        $this->assertEquals($user->id, $USER->id);
    }

    /**
     * Without a log store nothing can be found in the logs.
     *
     * @return void
     */
    public function test_logged_out_from_session_without_logstore(): void {
        set_config('enabled_stores', '', 'tool_log');
        get_log_manager(true);
        $user = $this->getDataGenerator()->create_user();
        $this->assertFalse(auth_plugin_relogin::logged_out_from_session($user->id, 'whatever'));
    }

    /**
     * The hook before the login page does nothing for logged in users.
     *
     * @return void
     */
    public function test_pre_loginpage_hook_when_logged_in(): void {
        $user = $this->getDataGenerator()->create_user();
        $this->setUser($user);
        $this->assertFalse($this->auth->pre_loginpage_hook());
        $this->assertTrue(isloggedin());
    }

    /**
     * The hook before the login page does nothing in CLI even with a valid cookie.
     *
     * @return void
     */
    public function test_pre_loginpage_hook_in_cli(): void {
        global $USER;
        $this->assertTrue(CLI_SCRIPT);

        $user = $this->getDataGenerator()->create_user();
        $_COOKIE[cookie::get_name()] = $this->add_session($user->id);

        $this->assertFalse($this->auth->pre_loginpage_hook());
        $this->assertEmpty($USER->id);
    }

    /**
     * Logging out removes the relogin cookie.
     *
     * @return void
     */
    public function test_postlogout_hook_removes_cookie(): void {
        $user = $this->getDataGenerator()->create_user();
        $_COOKIE[cookie::get_name()] = 'somesessionid';

        $this->auth->postlogout_hook($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }
}
