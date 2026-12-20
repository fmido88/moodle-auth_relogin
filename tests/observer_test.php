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

/**
 * Unit tests for the relogin event observer.
 *
 * @package    auth_relogin
 * @category   test
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \auth_relogin\observer
 */
final class observer_test extends \advanced_testcase {

    /**
     * Enable the plugin and start from a clean cookie jar.
     *
     * @return void
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        $_COOKIE = [];
        set_config('auth', 'relogin');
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
        return $sid;
    }

    /**
     * Trigger the login event of a user.
     *
     * @param \stdClass $user
     * @return void
     */
    private function trigger_login(\stdClass $user): void {
        \core\event\user_loggedin::create([
            'userid' => $user->id,
            'objectid' => $user->id,
            'other' => ['username' => $user->username],
        ])->trigger();
    }

    /**
     * Logging in stores the newest session id in the relogin cookie.
     *
     * @return void
     */
    public function test_login_sets_cookie(): void {
        $user = $this->getDataGenerator()->create_user();
        $this->add_session($user->id, time() - 100);
        $newest = $this->add_session($user->id, time() - 5);
        $this->add_session($user->id, time() - 50);

        $this->trigger_login($user);

        // Under CLI there is no PHP session id, so the newest stored session is used.
        $expected = session_id() !== '' ? session_id() : $newest;
        $this->assertArrayHasKey(cookie::get_name(), $_COOKIE);
        $this->assertSame($expected, $_COOKIE[cookie::get_name()]);
    }

    /**
     * Nothing is stored when the plugin is not enabled.
     *
     * @return void
     */
    public function test_plugin_disabled_sets_no_cookie(): void {
        set_config('auth', '');
        $this->assertFalse(is_enabled_auth('relogin'));
        $user = $this->getDataGenerator()->create_user();
        $this->add_session($user->id);

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * Nothing is stored for the guest.
     *
     * @return void
     */
    public function test_guest_sets_no_cookie(): void {
        $guest = guest_user();
        $this->add_session($guest->id);

        $this->trigger_login($guest);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * Nothing is stored for a suspended user.
     *
     * @return void
     */
    public function test_suspended_user_sets_no_cookie(): void {
        $user = $this->getDataGenerator()->create_user(['suspended' => 1]);
        $this->add_session($user->id);

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * Nothing is stored for a deleted user.
     *
     * @return void
     */
    public function test_deleted_user_sets_no_cookie(): void {
        $user = $this->getDataGenerator()->create_user(['deleted' => 1]);
        $this->add_session($user->id);

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * Nothing is stored when the user has no session to point to.
     *
     * @return void
     */
    public function test_no_sessions_sets_no_cookie(): void {
        if (session_id() !== '') {
            $this->markTestSkipped('A PHP session is active, so its id would be used.');
        }
        $user = $this->getDataGenerator()->create_user();

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }
}
