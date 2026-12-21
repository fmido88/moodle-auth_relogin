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
 * Unit tests for the "Keep me logged in" decision helper.
 *
 * @package    auth_relogin
 * @category   test
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \auth_relogin\remember
 */
final class remember_test extends \advanced_testcase {
    /**
     * Enable the plugin and start from a clean request.
     *
     * @return void
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        $_COOKIE = [];
        $_POST = [];
        $_GET = [];
        set_config('auth', 'relogin');
        $this->setUser(0);
    }

    /**
     * Clean up the request data.
     *
     * @return void
     */
    protected function tearDown(): void {
        $_COOKIE = [];
        $_POST = [];
        $_GET = [];
        parent::tearDown();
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
     * The preference name and form field names are stable, other code and the JavaScript rely on them.
     *
     * @return void
     */
    public function test_constants(): void {
        $this->assertSame('auth_relogin_remember', remember::PREFERENCE);
        $this->assertSame('relogin_remember', remember::FIELD);
        $this->assertSame('relogin_remember_shown', remember::FIELD_SHOWN);
    }

    /**
     * User choice is on unless it is switched off.
     *
     * @return void
     */
    public function test_is_user_choice_enabled(): void {
        unset_config('userchoice', 'auth_relogin');
        $this->assertTrue(remember::is_user_choice_enabled());

        set_config('userchoice', 1, 'auth_relogin');
        $this->assertTrue(remember::is_user_choice_enabled());

        set_config('userchoice', 0, 'auth_relogin');
        $this->assertFalse(remember::is_user_choice_enabled());
    }

    /**
     * The site default is yes unless it is switched off.
     *
     * @return void
     */
    public function test_get_site_default(): void {
        unset_config('rememberdefault', 'auth_relogin');
        $this->assertTrue(remember::get_site_default());

        set_config('rememberdefault', 1, 'auth_relogin');
        $this->assertTrue(remember::get_site_default());

        set_config('rememberdefault', 0, 'auth_relogin');
        $this->assertFalse(remember::get_site_default());
    }

    /**
     * The user preference can be set, read and cleared.
     *
     * @return void
     */
    public function test_user_preference(): void {
        $user = $this->getDataGenerator()->create_user();
        $other = $this->getDataGenerator()->create_user();

        $this->assertNull(remember::get_user_preference($user->id));

        remember::set_user_preference($user->id, true);
        $this->assertTrue(remember::get_user_preference($user->id));

        remember::set_user_preference($user->id, false);
        $this->assertFalse(remember::get_user_preference($user->id));
        $this->assertSame('0', (string)get_user_preferences(remember::PREFERENCE, null, $user->id));

        // Other users are not affected.
        $this->assertNull(remember::get_user_preference($other->id));

        remember::set_user_preference($user->id, null);
        $this->assertNull(remember::get_user_preference($user->id));
    }

    /**
     * The preference of the current user is read too.
     *
     * @return void
     */
    public function test_user_preference_of_current_user(): void {
        $user = $this->getDataGenerator()->create_user();
        $this->setUser($user);

        remember::set_user_preference($user->id, false);
        $this->assertFalse(remember::get_user_preference($user->id));

        remember::set_user_preference($user->id, true);
        $this->assertTrue(remember::get_user_preference($user->id));
    }

    /**
     * Without the hidden field there is no form choice, whatever the checkbox value.
     *
     * @return void
     */
    public function test_get_form_choice_without_checkbox(): void {
        $this->assertNull(remember::get_form_choice());

        // Only the checkbox without the marker: the form was not ours.
        $_POST[remember::FIELD] = '1';
        $this->assertNull(remember::get_form_choice());
    }

    /**
     * With the hidden field the checkbox state is the choice, an unticked checkbox is not submitted.
     *
     * @return void
     */
    public function test_get_form_choice_with_checkbox(): void {
        $this->submit_form(true);
        $this->assertTrue(remember::get_form_choice());

        $_POST = [];
        $this->submit_form(false);
        $this->assertFalse(remember::get_form_choice());

        $_POST = [remember::FIELD_SHOWN => '1', remember::FIELD => '0'];
        $this->assertFalse(remember::get_form_choice());
    }

    /**
     * The form choice is never read from the query string, so a link cannot make the choice.
     *
     * @return void
     */
    public function test_get_form_choice_ignores_get(): void {
        $_GET = [remember::FIELD_SHOWN => '1', remember::FIELD => '1'];
        $this->assertNull(remember::get_form_choice());
    }

    /**
     * Every combination of the sources decides in the documented order.
     *
     * Order: user choice disabled or relogin, form checkbox, device choice, user preference, site default.
     *
     * @dataProvider should_remember_provider
     * @param bool|null $userchoice User choice setting, null for not configured.
     * @param bool|null $sitedefault Site default setting, null for not configured.
     * @param bool $isrelogin
     * @param bool|null $form Form checkbox, null if there is none.
     * @param string|null $device Device choice cookie value, null if there is none.
     * @param int|null $preference User preference, null if not set.
     * @param bool $expected
     * @return void
     */
    public function test_should_remember(
        ?bool $userchoice,
        ?bool $sitedefault,
        bool $isrelogin,
        ?bool $form,
        ?string $device,
        ?int $preference,
        bool $expected
    ): void {
        $user = $this->getDataGenerator()->create_user();
        if ($userchoice !== null) {
            set_config('userchoice', (int)$userchoice, 'auth_relogin');
        }
        if ($sitedefault !== null) {
            set_config('rememberdefault', (int)$sitedefault, 'auth_relogin');
        }
        $this->submit_form($form);
        if ($device !== null) {
            $_COOKIE[cookie::get_choice_name()] = $device;
        }
        if ($preference !== null) {
            remember::set_user_preference($user->id, (bool)$preference);
        }

        $this->assertSame($expected, remember::should_remember($user->id, $isrelogin));
    }

    /**
     * Data for test_should_remember.
     *
     * Columns: userchoice, sitedefault, isrelogin, form, device, preference, expected.
     *
     * @return array
     */
    public static function should_remember_provider(): array {
        return [
            // Nothing set at all: not configured means yes.
            'nothing set' => [null, null, false, null, null, null, true],
            // Site default.
            'site default yes' => [true, true, false, null, null, null, true],
            'site default no' => [true, false, false, null, null, null, false],
            // User preference beats the site default.
            'preference yes, default no' => [true, false, false, null, null, 1, true],
            'preference no, default yes' => [true, true, false, null, null, 0, false],
            // Device choice beats the preference and the site default.
            'device yes, preference no' => [true, false, false, null, '1', 0, true],
            'device no, preference yes' => [true, true, false, null, '0', 1, false],
            'device no, default yes' => [true, true, false, null, '0', null, false],
            'device yes, default no' => [true, false, false, null, '1', null, true],
            // An invalid device cookie is ignored.
            'invalid device, preference no' => [true, true, false, null, '2', 0, false],
            'invalid device, default no' => [true, false, false, null, 'yes', null, false],
            // The form checkbox beats everything.
            'form yes, device no, preference no, default no' => [true, false, false, true, '0', 0, true],
            'form no, device yes, preference yes, default yes' => [true, true, false, false, '1', 1, false],
            'form yes, nothing else' => [true, false, false, true, null, null, true],
            'form no, nothing else' => [true, true, false, false, null, null, false],
            // A relogin always keeps the cookie.
            'relogin, default no' => [true, false, true, null, null, null, true],
            'relogin, preference no' => [true, true, true, null, null, 0, true],
            'relogin, device no' => [true, true, true, null, '0', null, true],
            'relogin, form no' => [true, true, true, false, null, null, true],
            // With user choice off everybody is kept logged in.
            'choice off, default no' => [false, false, false, null, null, null, true],
            'choice off, preference no' => [false, true, false, null, null, 0, true],
            'choice off, device no' => [false, true, false, null, '0', null, true],
            'choice off, form no' => [false, false, false, false, null, null, true],
            'choice off, relogin' => [false, false, true, false, '0', 0, true],
        ];
    }

    /**
     * The checkbox is ticked from the device choice, otherwise from the site default.
     *
     * @return void
     */
    public function test_is_checked_by_default(): void {
        // Not configured means ticked.
        $this->assertTrue(remember::is_checked_by_default());

        set_config('rememberdefault', 0, 'auth_relogin');
        $this->assertFalse(remember::is_checked_by_default());

        // The last choice on the device wins over the site default.
        cookie::set_device_choice(true);
        $this->assertTrue(remember::is_checked_by_default());

        set_config('rememberdefault', 1, 'auth_relogin');
        cookie::set_device_choice(false);
        $this->assertFalse(remember::is_checked_by_default());

        // An invalid cookie is ignored.
        $_COOKIE[cookie::get_choice_name()] = 'maybe';
        $this->assertTrue(remember::is_checked_by_default());
    }

    /**
     * The preference definition describes a 0/1 integer that can be unset.
     *
     * @return void
     */
    public function test_get_preference_definition(): void {
        $definition = remember::get_preference_definition();

        $this->assertSame([remember::PREFERENCE], array_keys($definition));
        $this->assertSame(PARAM_INT, $definition[remember::PREFERENCE]['type']);
        $this->assertSame(NULL_ALLOWED, $definition[remember::PREFERENCE]['null']);
        $this->assertNull($definition[remember::PREFERENCE]['default']);
        $this->assertSame([0, 1], $definition[remember::PREFERENCE]['choices']);
        $this->assertIsCallable($definition[remember::PREFERENCE]['permissioncallback']);
    }

    /**
     * Only users themselves, and never the guest, may set the preference.
     *
     * @return void
     */
    public function test_preference_permission_callback(): void {
        $callback = remember::get_preference_definition()[remember::PREFERENCE]['permissioncallback'];
        $user = $this->getDataGenerator()->create_user();
        $other = $this->getDataGenerator()->create_user();

        $this->setUser($user);
        $this->assertTrue($callback($user, remember::PREFERENCE));
        $this->assertFalse($callback($other, remember::PREFERENCE));

        $this->setGuestUser();
        $this->assertFalse($callback(guest_user(), remember::PREFERENCE));
        $this->assertFalse($callback($user, remember::PREFERENCE));
    }

    /**
     * Get the AMD code the page will output.
     *
     * @return string
     */
    private function get_page_amd_code(): string {
        global $PAGE;
        return $PAGE->requires->get_end_code();
    }

    /**
     * Use a fresh page, so that nothing added by earlier tests is there.
     *
     * @return void
     */
    private function reset_page(): void {
        global $PAGE;
        $PAGE = new \moodle_page();
        $PAGE->set_context(\context_system::instance());
        $PAGE->set_url('/');
    }

    /**
     * The checkbox script is added for a logged out visitor when the plugin is enabled.
     *
     * @return void
     */
    public function test_add_checkbox_js_added_for_visitor(): void {
        $this->reset_page();
        $this->setUser(null);

        remember::add_checkbox_js();

        $code = $this->get_page_amd_code();
        $this->assertStringContainsString('auth_relogin/remember', $code);
        $this->assertStringContainsString(remember::FIELD_SHOWN, $code);
    }

    /**
     * The checkbox script is not added when the plugin is disabled.
     *
     * @return void
     */
    public function test_add_checkbox_js_plugin_disabled(): void {
        set_config('auth', 'email');
        $this->reset_page();

        remember::add_checkbox_js();

        $this->assertStringNotContainsString('auth_relogin/remember', $this->get_page_amd_code());
    }

    /**
     * The checkbox script is not added when users cannot choose.
     *
     * @return void
     */
    public function test_add_checkbox_js_user_choice_disabled(): void {
        set_config('userchoice', 0, 'auth_relogin');
        $this->reset_page();

        remember::add_checkbox_js();

        $this->assertStringNotContainsString('auth_relogin/remember', $this->get_page_amd_code());
    }

    /**
     * The checkbox script is not added for logged in users.
     *
     * @return void
     */
    public function test_add_checkbox_js_logged_in(): void {
        $this->setUser($this->getDataGenerator()->create_user());
        $this->reset_page();

        remember::add_checkbox_js();

        $this->assertStringNotContainsString('auth_relogin/remember', $this->get_page_amd_code());
    }
}
