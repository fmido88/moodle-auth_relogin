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

    /** @var string The PHP session id before the test, restored afterwards. */
    private $originalsid = '';

    /**
     * Enable the plugin and start from a clean cookie jar, with no PHP session id.
     *
     * @return void
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        $this->originalsid = session_id();
        $_COOKIE = [];
        $_POST = [];
        $_GET = [];
        set_config('auth', 'relogin');
    }

    /**
     * Clean up the cookie jar, the request data, the PHP session id and the observers.
     *
     * @return void
     */
    protected function tearDown(): void {
        $_COOKIE = [];
        $_POST = [];
        $_GET = [];
        try {
            @session_id($this->originalsid);
        } catch (\Throwable $e) {
            // Nothing to restore if the id could never be changed.
            unset($e);
        }
        \core\event\manager::phpunit_reset();
        parent::tearDown();
    }

    /**
     * Give the process a PHP session id, as a web request has. Skips the test if PHP refuses.
     *
     * @return string The session id.
     */
    private function start_session_id(): string {
        $sid = md5(random_string());
        try {
            @session_id($sid);
        } catch (\Throwable $e) {
            $this->markTestSkipped('The PHP session id cannot be set in this environment: ' . $e->getMessage());
        }
        if (session_id() !== $sid) {
            $this->markTestSkipped('The PHP session id cannot be set in this environment.');
        }
        return $sid;
    }

    /**
     * Simulate the login form submission.
     *
     * @param bool|null $checked null if the form had no checkbox, otherwise the state of the checkbox.
     * @return void
     */
    private function submit_form(?bool $checked): void {
        if ($checked === null) {
            return;
        }
        $_POST[remember::FIELD_SHOWN] = '1';
        if ($checked) {
            $_POST[remember::FIELD] = '1';
        }
    }

    /**
     * Trigger the login event of a user.
     *
     * @param \stdClass $user
     * @param string|null $method The authentication method, as complete_user_login() records it.
     * @return void
     */
    private function trigger_login(\stdClass $user, ?string $method = null): void {
        $other = ['username' => $user->username];
        if ($method !== null) {
            $other['extrauserinfo'] = ['method' => $method];
        }
        \core\event\user_loggedin::create([
            'userid' => $user->id,
            'objectid' => $user->id,
            'other' => $other,
        ])->trigger();
    }

    /**
     * Without a PHP session id (CLI, web services) there is no cookie to set.
     *
     * @return void
     */
    public function test_no_session_id_sets_no_cookie(): void {
        try {
            @session_id('');
        } catch (\Throwable $e) {
            $this->markTestSkipped('The PHP session id cannot be cleared in this environment.');
        }
        if (session_id() !== '') {
            $this->markTestSkipped('A PHP session is active, so its id would be used.');
        }
        $user = $this->getDataGenerator()->create_user();
        $this->submit_form(true);

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
        $this->assertNull(cookie::get_device_choice());
    }

    /**
     * Logging in stores the session id in the relogin cookie.
     *
     * @return void
     */
    public function test_login_sets_cookie(): void {
        $sid = $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();

        $this->trigger_login($user);

        $this->assertArrayHasKey(cookie::get_name(), $_COOKIE);
        $this->assertSame($sid, $_COOKIE[cookie::get_name()]);
    }

    /**
     * Nothing is stored when the plugin is not enabled.
     *
     * @return void
     */
    public function test_plugin_disabled_sets_no_cookie(): void {
        $this->start_session_id();
        set_config('auth', '');
        $this->assertFalse(is_enabled_auth('relogin'));
        $user = $this->getDataGenerator()->create_user();
        $this->submit_form(false);

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
        $this->assertNull(cookie::get_device_choice());
    }

    /**
     * Nothing is stored for the guest.
     *
     * @return void
     */
    public function test_guest_sets_no_cookie(): void {
        $this->start_session_id();

        $this->trigger_login(guest_user());

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * Nothing is stored for a suspended user.
     *
     * @return void
     */
    public function test_suspended_user_sets_no_cookie(): void {
        $this->start_session_id();
        $user = $this->getDataGenerator()->create_user(['suspended' => 1]);

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * Nothing is stored for a deleted user.
     *
     * @return void
     */
    public function test_deleted_user_sets_no_cookie(): void {
        $this->start_session_id();
        $user = $this->getDataGenerator()->create_user(['deleted' => 1]);

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * Unticking the checkbox gives no relogin cookie and is remembered for the device.
     *
     * @return void
     */
    public function test_form_choice_no(): void {
        $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();
        // A cookie left over from an earlier login must be removed.
        $_COOKIE[cookie::get_name()] = 'oldsid';
        $this->submit_form(false);

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
        $this->assertSame('0', $_COOKIE[cookie::get_choice_name()]);
        $this->assertFalse(cookie::get_device_choice());
    }

    /**
     * Ticking the checkbox sets the relogin cookie and is remembered for the device.
     *
     * @return void
     */
    public function test_form_choice_yes(): void {
        $sid = $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();
        set_config('rememberdefault', 0, 'auth_relogin');
        $this->submit_form(true);

        $this->trigger_login($user);

        $this->assertSame($sid, $_COOKIE[cookie::get_name()]);
        $this->assertSame('1', $_COOKIE[cookie::get_choice_name()]);
        $this->assertTrue(cookie::get_device_choice());
    }

    /**
     * Without a checkbox on the form the device choice is not changed.
     *
     * @return void
     */
    public function test_no_form_choice_keeps_device_choice(): void {
        $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();
        cookie::set_device_choice(false);

        $this->trigger_login($user);

        $this->assertFalse(cookie::get_device_choice());
        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * A user who chose not to be kept logged in gets no cookie when the form has no checkbox.
     *
     * @return void
     */
    public function test_preference_no_unsets_cookie(): void {
        $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();
        remember::set_user_preference($user->id, false);
        $_COOKIE[cookie::get_name()] = 'oldsid';

        $this->trigger_login($user);

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
        // No checkbox was submitted, so nothing is remembered for the device.
        $this->assertNull(cookie::get_device_choice());
    }

    /**
     * A user who chose to be kept logged in gets the cookie even if the site default is no.
     *
     * @return void
     */
    public function test_preference_yes_overrides_site_default(): void {
        $sid = $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();
        set_config('rememberdefault', 0, 'auth_relogin');
        remember::set_user_preference($user->id, true);

        $this->trigger_login($user);

        $this->assertSame($sid, $_COOKIE[cookie::get_name()]);
    }

    /**
     * The site default is used when nobody chose anything.
     *
     * @return void
     */
    public function test_site_default(): void {
        $sid = $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();

        // Not configured means yes.
        $this->trigger_login($user);
        $this->assertSame($sid, $_COOKIE[cookie::get_name()]);

        set_config('rememberdefault', 0, 'auth_relogin');
        $this->trigger_login($user);
        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * A relogin keeps the cookie even if the site default is no, the user already chose on this device.
     *
     * @return void
     */
    public function test_relogin_event_keeps_cookie(): void {
        $sid = $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();
        set_config('rememberdefault', 0, 'auth_relogin');

        $this->trigger_login($user, 'auth_relogin');

        $this->assertSame($sid, $_COOKIE[cookie::get_name()]);
    }

    /**
     * Any other login method follows the normal rules.
     *
     * @return void
     */
    public function test_other_method_follows_rules(): void {
        $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();
        set_config('rememberdefault', 0, 'auth_relogin');

        $this->trigger_login($user, 'oauth2');

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * With user choice disabled everybody is kept logged in, whatever the form says.
     *
     * @return void
     */
    public function test_user_choice_disabled_always_sets_cookie(): void {
        $sid = $this->start_session_id();
        $user = $this->getDataGenerator()->create_user();
        set_config('userchoice', 0, 'auth_relogin');
        set_config('rememberdefault', 0, 'auth_relogin');
        remember::set_user_preference($user->id, false);
        $this->submit_form(false);

        $this->trigger_login($user);

        $this->assertSame($sid, $_COOKIE[cookie::get_name()]);
    }
}
