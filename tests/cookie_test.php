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
 * Unit tests for the relogin cookie helper.
 *
 * @package    auth_relogin
 * @category   test
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \auth_relogin\cookie
 */
final class cookie_test extends \advanced_testcase {

    /** @var string The site short name before the test changed it. */
    private $originalshortname;

    /**
     * Start from a clean cookie jar and remember the site short name.
     *
     * @return void
     */
    protected function setUp(): void {
        global $SITE;
        parent::setUp();
        $this->resetAfterTest();
        $_COOKIE = [];
        $this->originalshortname = $SITE->shortname;
    }

    /**
     * Restore the global state touched by the tests.
     *
     * @return void
     */
    protected function tearDown(): void {
        global $SITE;
        $SITE->shortname = $this->originalshortname;
        $_COOKIE = [];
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
     * An ASCII short name is appended as it is.
     *
     * @return void
     */
    public function test_get_name_ascii_shortname(): void {
        global $SITE;
        $SITE->shortname = 'MySite1';
        $this->assertSame('ReLoginMoodleMySite1', cookie::get_name());
    }

    /**
     * Spaces and symbols are stripped from the short name.
     *
     * @return void
     */
    public function test_get_name_strips_spaces_and_symbols(): void {
        global $SITE;
        $SITE->shortname = 'My Site-1 !@#_x';
        $this->assertSame('ReLoginMoodleMySite1x', cookie::get_name());
    }

    /**
     * A short name without latin characters still gives a valid cookie name.
     *
     * @return void
     */
    public function test_get_name_arabic_shortname(): void {
        global $SITE;
        $SITE->shortname = 'موقعي';
        $name = cookie::get_name();
        $this->assertMatchesRegularExpression('/^ReLoginMoodle[a-zA-Z0-9]*$/', $name);
        $this->assertStringStartsWith('ReLoginMoodle', $name);
    }

    /**
     * An empty short name gives the bare prefix.
     *
     * @return void
     */
    public function test_get_name_empty_shortname(): void {
        global $SITE;
        $SITE->shortname = '';
        $this->assertSame('ReLoginMoodle', cookie::get_name());
    }

    /**
     * The short name part is limited to 50 characters.
     *
     * @return void
     */
    public function test_get_name_is_truncated(): void {
        global $SITE;
        $SITE->shortname = str_repeat('a', 80);
        $name = cookie::get_name();
        $this->assertSame('ReLoginMoodle' . str_repeat('a', 50), $name);
        $this->assertSame(strlen('ReLoginMoodle') + 50, strlen($name));
    }

    /**
     * The core session cookie name follows $CFG->sessioncookie.
     *
     * @return void
     */
    public function test_get_session_cookie_name(): void {
        global $CFG;

        $CFG->sessioncookie = '';
        $this->assertSame('MoodleSession', cookie::get_session_cookie_name());

        unset($CFG->sessioncookie);
        $this->assertSame('MoodleSession', cookie::get_session_cookie_name());

        $CFG->sessioncookie = 'xyz';
        $this->assertSame('MoodleSessionxyz', cookie::get_session_cookie_name());
    }

    /**
     * The lifetime defaults to 30 days.
     *
     * @return void
     */
    public function test_get_lifetime_default(): void {
        unset_config('cookielifetime', 'auth_relogin');
        $this->assertSame(30 * DAYSECS, cookie::get_lifetime());
        $this->assertSame(cookie::DEFAULT_LIFETIME, cookie::get_lifetime());
    }

    /**
     * A configured lifetime is used.
     *
     * @return void
     */
    public function test_get_lifetime_configured(): void {
        set_config('cookielifetime', 3600, 'auth_relogin');
        $this->assertSame(3600, cookie::get_lifetime());
    }

    /**
     * Invalid values fall back to the default.
     *
     * @return void
     */
    public function test_get_lifetime_invalid_falls_back(): void {
        foreach ([0, -5, 'abc', ''] as $value) {
            set_config('cookielifetime', $value, 'auth_relogin');
            $this->assertSame(cookie::DEFAULT_LIFETIME, cookie::get_lifetime(), 'Value: ' . var_export($value, true));
        }
    }

    /**
     * The options match what core uses for its session cookie.
     *
     * @return void
     */
    public function test_get_options(): void {
        global $CFG;

        $CFG->sessioncookiepath = '/moodle/';
        $CFG->sessioncookiedomain = 'example.org';
        $expires = time() + 1000;

        $options = cookie::get_options($expires);

        $this->assertEqualsCanonicalizing(
            ['expires', 'path', 'domain', 'secure', 'httponly', 'samesite'],
            array_keys($options)
        );
        $this->assertSame($expires, $options['expires']);
        $this->assertSame('/moodle/', $options['path']);
        $this->assertSame('example.org', $options['domain']);
        $this->assertSame(is_moodle_cookie_secure(), $options['secure']);
        $this->assertTrue($options['httponly']);
        $this->assertSame('Lax', $options['samesite']);
    }

    /**
     * Path and domain have defaults when not configured.
     *
     * @return void
     */
    public function test_get_options_defaults(): void {
        global $CFG;

        unset($CFG->sessioncookiepath, $CFG->sessioncookiedomain);
        $options = cookie::get_options(123);
        $this->assertSame('/', $options['path']);
        $this->assertSame('', $options['domain']);
    }

    /**
     * Setting and unsetting the cookie is reflected in $_COOKIE.
     *
     * @return void
     */
    public function test_set_and_unset(): void {
        $name = cookie::get_name();
        $this->assertArrayNotHasKey($name, $_COOKIE);

        cookie::set('abc123');
        $this->assertSame('abc123', $_COOKIE[$name]);

        cookie::set('def456');
        $this->assertSame('def456', $_COOKIE[$name]);

        cookie::unset();
        $this->assertArrayNotHasKey($name, $_COOKIE);

        // Unsetting a cookie that is not there is harmless.
        cookie::unset();
        $this->assertArrayNotHasKey($name, $_COOKIE);
    }

    /**
     * An empty session id gives nothing.
     *
     * @return void
     */
    public function test_get_session_empty_sid(): void {
        $this->assertNull(cookie::get_session(''));
    }

    /**
     * An unknown session id gives nothing.
     *
     * @return void
     */
    public function test_get_session_unknown_sid(): void {
        $this->assertNull(cookie::get_session('doesnotexist' . md5(random_string())));
    }

    /**
     * A session of nobody (userid 0) gives nothing.
     *
     * @return void
     */
    public function test_get_session_without_user(): void {
        $sid = $this->add_session(0);
        $this->assertNull(cookie::get_session($sid));
    }

    /**
     * A session of a user gives the stored record.
     *
     * @return void
     */
    public function test_get_session_valid(): void {
        $user = $this->getDataGenerator()->create_user();
        $sid = $this->add_session($user->id);

        $session = cookie::get_session($sid);

        $this->assertInstanceOf(\stdClass::class, $session);
        $this->assertSame($sid, $session->sid);
        $this->assertEquals($user->id, $session->userid);
    }

    /**
     * The device choice cookie name is built from the relogin cookie name.
     *
     * @return void
     */
    public function test_get_choice_name(): void {
        global $SITE;
        $SITE->shortname = 'MySite1';
        $this->assertSame('ReLoginMoodleMySite1Choice', cookie::get_choice_name());
        $this->assertNotSame(cookie::get_name(), cookie::get_choice_name());
    }

    /**
     * Without the cookie there is no device choice.
     *
     * @return void
     */
    public function test_get_device_choice_default_null(): void {
        $this->assertNull(cookie::get_device_choice());
    }

    /**
     * Setting the device choice is reflected in $_COOKIE and read back.
     *
     * @return void
     */
    public function test_set_and_get_device_choice(): void {
        $name = cookie::get_choice_name();

        cookie::set_device_choice(true);
        $this->assertSame('1', $_COOKIE[$name]);
        $this->assertTrue(cookie::get_device_choice());

        cookie::set_device_choice(false);
        $this->assertSame('0', $_COOKIE[$name]);
        $this->assertFalse(cookie::get_device_choice());

        // The relogin cookie itself is not touched.
        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
    }

    /**
     * Only the values 0 and 1 are accepted as device choice.
     *
     * @dataProvider device_choice_provider
     * @param mixed $value The raw cookie value.
     * @param bool|null $expected
     * @return void
     */
    public function test_get_device_choice_values($value, ?bool $expected): void {
        $_COOKIE[cookie::get_choice_name()] = $value;
        $this->assertSame($expected, cookie::get_device_choice());
    }

    /**
     * Raw cookie values and the choice they give.
     *
     * @return array
     */
    public static function device_choice_provider(): array {
        return [
            'one' => ['1', true],
            'zero' => ['0', false],
            'two' => ['2', null],
            'yes' => ['yes', null],
            'true' => ['true', null],
            'empty' => ['', null],
            'minus one' => ['-1', null],
            'padded' => [' 1', null],
            'array' => [['1'], null],
            'integer one' => [1, null],
        ];
    }

    /**
     * Unsetting the relogin cookie keeps the device choice, that one must survive a logout.
     *
     * @return void
     */
    public function test_unset_keeps_device_choice(): void {
        cookie::set('abc');
        cookie::set_device_choice(false);

        cookie::unset();

        $this->assertArrayNotHasKey(cookie::get_name(), $_COOKIE);
        $this->assertFalse(cookie::get_device_choice());
    }
}
