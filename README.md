# ReLogin #

In Moodle session Manger, the cookies saved is a session cookies which will be deleted when the browser closed or becomes inactive which bothers some users as they have to re-login again even if the session is not expired, this plugin provide auto login mechanism to re-login the users with unexpired sessions.

This plugin works as when user logged in, it saves a permanent cookies with the same session id, so when the user opens the browser again the plugin searches for that cookie and check for this session if not expired yet, and re-login the user again automatically.

Normally this plugin searches for this cookies whenever the page required login, but admins can choose to make it work in the login page too or at any page.

Cookies stored by this plugin expires if the user normally logged out.

Sessions are looked up through the Moodle session manager, so any session store (database, redis, ...) works on Moodle 4.4 and later. Older versions fall back to the sessions table.

## Settings ##

- **Also on the login page**: also log the user in again when they open the login page.
- **Also on pages open to guests**: also log the user in again on pages they could open as a guest (courses with guest access, "Auto-login guests"), instead of letting them browse as a guest.
- **Cookie lifetime**: how long the relogin cookie is kept (default 30 days). The user is only logged in again while the session itself has not timed out, so set `sessiontimeout` accordingly.
- **Let users choose**: adds a "Keep me logged in" checkbox to login forms and a preference page (Preferences > Keep me logged in). If disabled, everybody is kept logged in.
- **Keep users logged in by default**: the default when a user did not choose.

## Keep me logged in ##

When users may choose, whether a login keeps the user logged in is decided in this order:

1. The "Keep me logged in" checkbox of the submitted login form.
2. The last choice made with that checkbox on the same device (a small cookie).
3. The user's preference (Preferences > Keep me logged in).
4. The site default.

The checkbox is added by JavaScript to every form posting to `login/index.php` that has a password field, so it works with any theme, the login block and login forms in popups. Logins without that form (OAuth 2, SSO, a form where JavaScript did not run) use 2-4. On the login form the checkbox starts ticked or not from the device's last choice, otherwise the site default.

Changing the preference takes effect at the next login; it does not remove cookies already stored on other devices.

## Multi-factor authentication ##

An automatic login starts a new session, so `tool_mfa` asks for the other factors again, as after a normal login. The plugin does not bypass MFA.

## Logs ##

Every automatic login triggers the event `\auth_relogin\event\user_relogged_in`. The standard "User has logged in" event of that login carries `extrauserinfo.method = auth_relogin`.

## Changes ##

### 1.4.2 ###
- Fix: the automatic login failed with an exception on Moodle older than 4.4.
- Tests run on older Moodle versions and on PostgreSQL.

### 1.4.1 ###
- "Keep me logged in" checkbox on all login forms (any theme) and a user preference, with a site default (#2).
- The relogin cookie is only set for logins in a browser session.
- Clearer texts for the login page and guest page settings.
- Privacy provider exports the new preference.

### 1.4 ###
- Sessions are read through the session manager, so redis and other session stores work (#6, #7 by @dmitriim).
- New setting for the cookie lifetime (#4).
- New event when a user is logged in again (#5).
- Missing privacy string (#3).
- The old session is destroyed after an automatic login instead of being left behind.
- Users whose authentication method is disabled or who are not confirmed are not logged in again.
- The relogin cookie is always HttpOnly and uses the same SameSite rules as the core session cookie.
- After a relogin on a request with a sesskey, the user goes back to the same page instead of the front page.
- PHPUnit and Behat tests, GitHub Actions CI.

## Installing via uploaded ZIP file ##

1. Log in to your Moodle site as an admin and go to _Site administration >
   Plugins > Install plugins_.
2. Upload the ZIP file with the plugin code. You should only be prompted to add
   extra details if your plugin type is not automatically detected.
3. Check the plugin validation report and finish the installation.

## Installing manually ##

The plugin can be also installed by putting the contents of this directory to

    {your/moodle/dirroot}/auth/relogin

Afterwards, log in to your Moodle site as an admin and go to _Site administration >
Notifications_ to complete the installation.

Alternatively, you can run

    $ php admin/cli/upgrade.php

to complete the installation from the command line.

## License ##

2023 Mohammad Farouk <phun.for.physics@gmail.com>

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE.  See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
this program.  If not, see <https://www.gnu.org/licenses/>.
