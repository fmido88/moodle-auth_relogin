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
 * @covers     ::auth_relogin_before_footer
 * @covers     ::auth_relogin_extend_navigation_user_settings
 * @covers     ::auth_relogin_user_preferences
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

    /**
     * The footer callback for old Moodle versions adds nothing to the output.
     *
     * @return void
     */
    public function test_before_footer_returns_empty_string(): void {
        $this->assertSame('', auth_relogin_before_footer());
    }

    /**
     * The user preferences are the ones of the remember helper.
     *
     * @return void
     */
    public function test_user_preferences(): void {
        $preferences = auth_relogin_user_preferences();

        $this->assertSame([remember::PREFERENCE], array_keys($preferences));
        $this->assertSame(
            array_keys(remember::get_preference_definition()[remember::PREFERENCE]),
            array_keys($preferences[remember::PREFERENCE])
        );
    }

    /**
     * Build a navigation tree with the user account container.
     *
     * @return \navigation_node[] The root and the user account container.
     */
    private function build_navigation(): array {
        $root = new \navigation_node([
            'text' => 'Root',
            'key' => 'root',
            'type' => \navigation_node::TYPE_SYSTEM,
        ]);
        $container = $root->add('Account', null, \navigation_node::TYPE_CONTAINER, null, 'useraccount');
        return [$root, $container];
    }

    /**
     * Call the user settings navigation callback.
     *
     * @param \navigation_node $root
     * @param \stdClass $user The user whose preferences are shown.
     * @return void
     */
    private function extend_navigation(\navigation_node $root, \stdClass $user): void {
        auth_relogin_extend_navigation_user_settings(
            $root,
            $user,
            \context_user::instance($user->id),
            get_course(SITEID),
            \context_course::instance(SITEID)
        );
    }

    /**
     * Users see the preference link on their own preferences page.
     *
     * @return void
     */
    public function test_extend_navigation_own_user(): void {
        $user = $this->getDataGenerator()->create_user();
        $this->setUser($user);
        [$root, $container] = $this->build_navigation();

        $this->extend_navigation($root, $user);

        $node = $container->get('auth_relogin_preferences');
        $this->assertInstanceOf(\navigation_node::class, $node);
        $this->assertSame(get_string('rememberme', 'auth_relogin'), $node->text);
        $this->assertSame(\navigation_node::TYPE_SETTING, $node->type);
        $this->assertSame('/auth/relogin/preferences.php', $node->action->out_as_local_url(false));
    }

    /**
     * Nobody sees the link on the preferences page of another user.
     *
     * @return void
     */
    public function test_extend_navigation_other_user(): void {
        $user = $this->getDataGenerator()->create_user();
        $other = $this->getDataGenerator()->create_user();
        $this->setUser($user);
        [$root, $container] = $this->build_navigation();

        $this->extend_navigation($root, $other);

        $this->assertFalse($container->get('auth_relogin_preferences'));
    }

    /**
     * The link is not added when users cannot choose.
     *
     * @return void
     */
    public function test_extend_navigation_user_choice_disabled(): void {
        $user = $this->getDataGenerator()->create_user();
        $this->setUser($user);
        set_config('userchoice', 0, 'auth_relogin');
        [$root, $container] = $this->build_navigation();

        $this->extend_navigation($root, $user);

        $this->assertFalse($container->get('auth_relogin_preferences'));
    }

    /**
     * The link is not added when the plugin is not enabled.
     *
     * @return void
     */
    public function test_extend_navigation_plugin_disabled(): void {
        $user = $this->getDataGenerator()->create_user();
        $this->setUser($user);
        set_config('auth', 'email');
        [$root, $container] = $this->build_navigation();

        $this->extend_navigation($root, $user);

        $this->assertFalse($container->get('auth_relogin_preferences'));
    }

    /**
     * Nothing is added when the user account container does not exist.
     *
     * @return void
     */
    public function test_extend_navigation_without_container(): void {
        $user = $this->getDataGenerator()->create_user();
        $this->setUser($user);
        $root = new \navigation_node([
            'text' => 'Root',
            'key' => 'root',
            'type' => \navigation_node::TYPE_SYSTEM,
        ]);

        $this->extend_navigation($root, $user);

        $this->assertFalse($root->find('auth_relogin_preferences', null));
    }
}
