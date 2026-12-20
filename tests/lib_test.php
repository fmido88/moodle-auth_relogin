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

defined('MOODLE_INTERNAL') || die();

global $CFG;
require_once($CFG->dirroot . '/auth/relogin/lib.php');

/**
 * Unit tests for the functions in lib.php.
 *
 * @package    auth_relogin
 * @category   test
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     ::auth_relogin_apply_login
 * @covers     ::auth_relogin_after_require_login
 */
final class lib_test extends \advanced_testcase {

    /**
     * Start with a valid session cookie and nobody logged in.
     *
     * @return void
     */
    protected function setUp(): void {
        global $DB;
        parent::setUp();
        $this->resetAfterTest();
        $this->setUser(0);

        $user = $this->getDataGenerator()->create_user();
        $sid = md5(random_string());
        $DB->insert_record('sessions', (object) [
            'state' => 0,
            'sid' => $sid,
            'userid' => $user->id,
            'sessdata' => null,
            'timecreated' => time(),
            'timemodified' => time(),
            'firstip' => '127.0.0.1',
            'lastip' => '127.0.0.1',
        ]);
        $_COOKIE = [cookie::get_name() => $sid];
        set_config('auth', 'relogin');
        set_config('anypage', 1, 'auth_relogin');
    }

    /**
     * Clean up the cookie jar.
     *
     * @return void
     */
    protected function tearDown(): void {
        $_COOKIE = [];
        parent::tearDown();
    }

    /**
     * Assert that calling a function did not log anybody in.
     *
     * @param callable $function
     * @return void
     */
    private function assert_nobody_logged_in(callable $function): void {
        global $USER;
        $sink = $this->redirectEvents();
        $function();
        $events = $sink->get_events();
        $sink->close();

        $this->assertEmpty($USER->id);
        $this->assertFalse(isloggedin());
        $this->assertEmpty($events);
    }

    /**
     * Nothing happens when the plugin is not enabled.
     *
     * @return void
     */
    public function test_apply_login_plugin_disabled(): void {
        set_config('auth', 'email');
        $this->assertFalse(is_enabled_auth('relogin'));
        $this->assert_nobody_logged_in('auth_relogin_apply_login');
    }

    /**
     * Nothing happens in CLI scripts.
     *
     * @return void
     */
    public function test_apply_login_in_cli(): void {
        $this->assertTrue(CLI_SCRIPT);
        $this->assert_nobody_logged_in('auth_relogin_apply_login');
    }

    /**
     * Nothing happens after require_login when the any page setting is off.
     *
     * @return void
     */
    public function test_after_require_login_anypage_off(): void {
        set_config('anypage', 0, 'auth_relogin');
        $this->assert_nobody_logged_in('auth_relogin_after_require_login');
    }

    /**
     * Nothing happens after require_login when the plugin is not enabled.
     *
     * @return void
     */
    public function test_after_require_login_plugin_disabled(): void {
        set_config('auth', 'email');
        $this->assert_nobody_logged_in('auth_relogin_after_require_login');
    }

    /**
     * Nothing happens after require_login in CLI scripts.
     *
     * @return void
     */
    public function test_after_require_login_in_cli(): void {
        $this->assert_nobody_logged_in('auth_relogin_after_require_login');
    }
}
