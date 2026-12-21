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

namespace auth_relogin\event;

/**
 * Unit tests for the user_relogged_in event.
 *
 * @package    auth_relogin
 * @category   test
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \auth_relogin\event\user_relogged_in
 */
final class user_relogged_in_test extends \advanced_testcase {

    /**
     * The event created for a user has the expected data and can be triggered.
     *
     * @return void
     */
    public function test_create_from_userid(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user();

        $sink = $this->redirectEvents();
        $event = user_relogged_in::create_from_userid($user->id);
        $event->trigger();
        $events = $sink->get_events();
        $sink->close();

        $this->assertCount(1, $events);
        $event = reset($events);
        $this->assertInstanceOf(user_relogged_in::class, $event);
        $this->assertEquals($user->id, $event->objectid);
        $this->assertEquals($user->id, $event->userid);
        $this->assertSame('user', $event->objecttable);
        $this->assertEquals(\context_system::instance()->id, $event->contextid);
        $this->assertSame('r', $event->crud);
        $this->assertSame(\core\event\base::LEVEL_OTHER, $event->edulevel);
        $this->assertEventContextNotUsed($event);
    }

    /**
     * The event name is the language string.
     *
     * @return void
     */
    public function test_get_name(): void {
        $this->assertSame(get_string('eventuserreloggedin', 'auth_relogin'), user_relogged_in::get_name());
        $this->assertNotEmpty(user_relogged_in::get_name());
    }

    /**
     * The description mentions the user id.
     *
     * @return void
     */
    public function test_get_description(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user();
        $event = user_relogged_in::create_from_userid($user->id);
        $this->assertStringContainsString("'{$user->id}'", $event->get_description());
    }

    /**
     * The URL points at the profile of the user.
     *
     * @return void
     */
    public function test_get_url(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user();
        $event = user_relogged_in::create_from_userid($user->id);

        $url = $event->get_url();

        $this->assertInstanceOf(\moodle_url::class, $url);
        $expected = new \moodle_url('/user/profile.php', ['id' => $user->id]);
        $this->assertSame($expected->out(false), $url->out(false));
    }

    /**
     * The object id is mapped for restore.
     *
     * @return void
     */
    public function test_get_objectid_mapping(): void {
        $this->assertSame(['db' => 'user', 'restore' => 'user'], user_relogged_in::get_objectid_mapping());
    }
}
