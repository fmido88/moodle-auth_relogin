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

namespace auth_relogin\privacy;

use auth_relogin\remember;
use core_privacy\local\metadata\collection;
use core_privacy\local\request\transform;
use core_privacy\local\request\writer;

/**
 * Unit tests for the privacy provider of auth_relogin.
 *
 * @package    auth_relogin
 * @category   test
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \auth_relogin\privacy\provider
 */
final class provider_test extends \core_privacy\tests\provider_testcase {

    /**
     * The provider declares its data and exports user preferences.
     *
     * @return void
     */
    public function test_provider_interfaces(): void {
        $this->assertTrue(is_subclass_of(provider::class, \core_privacy\local\metadata\provider::class));
        $this->assertTrue(is_subclass_of(provider::class, \core_privacy\local\request\user_preference_provider::class));
        $this->assertFalse(is_subclass_of(provider::class, \core_privacy\local\metadata\null_provider::class));
    }

    /**
     * The metadata describes the user preference with a language string that exists.
     *
     * @return void
     */
    public function test_get_metadata(): void {
        $collection = provider::get_metadata(new collection('auth_relogin'));

        $items = $collection->get_collection();
        $this->assertCount(1, $items);
        $item = reset($items);
        $this->assertInstanceOf(\core_privacy\local\metadata\types\user_preference::class, $item);
        $this->assertSame(remember::PREFERENCE, $item->get_name());
        $this->assertTrue(get_string_manager()->string_exists($item->get_summary(), 'auth_relogin'));
    }

    /**
     * A user who never chose has nothing to export.
     *
     * @return void
     */
    public function test_export_user_preferences_without_preference(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user();
        $this->setUser($user);

        provider::export_user_preferences($user->id);

        $writer = writer::with_context(\context_system::instance());
        $this->assertEmpty((array)$writer->get_user_preferences('auth_relogin'));
    }

    /**
     * Both choices are exported as yes or no with a description.
     *
     * @return void
     */
    public function test_export_user_preferences_with_preference(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user();
        $this->setUser($user);

        remember::set_user_preference($user->id, true);
        provider::export_user_preferences($user->id);
        $preferences = writer::with_context(\context_system::instance())->get_user_preferences('auth_relogin');
        $this->assertTrue(isset($preferences->{remember::PREFERENCE}));
        $this->assertSame(transform::yesno(true), $preferences->{remember::PREFERENCE}->value);
        $this->assertSame(get_string('rememberme', 'auth_relogin'), $preferences->{remember::PREFERENCE}->description);

        writer::reset();
        remember::set_user_preference($user->id, false);
        provider::export_user_preferences($user->id);
        $preferences = writer::with_context(\context_system::instance())->get_user_preferences('auth_relogin');
        $this->assertSame(transform::yesno(false), $preferences->{remember::PREFERENCE}->value);
    }

    /**
     * Only the preference of the requested user is exported.
     *
     * @return void
     */
    public function test_export_user_preferences_other_user(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user();
        $other = $this->getDataGenerator()->create_user();
        $this->setUser($user);
        remember::set_user_preference($other->id, false);

        provider::export_user_preferences($user->id);

        $writer = writer::with_context(\context_system::instance());
        $this->assertEmpty((array)$writer->get_user_preferences('auth_relogin'));
    }
}
