# ReLogin #

In Moodle session Manger, the cookies saved is a session cookies which will be deleted when the browser closed or becomes inactive which bothers some users as they have to re-login again even if the session is not expired, this plugin provide auto login mechanism to re-login the users with unexpired sessions.

This plugin works as when user logged in, it saves a permanent cookies with the same session id, so when the user opens the browser again the plugin searches for that cookie and check for this session if not expired yet, and re-login the user again automatically.

Normally this plugin searches for this cookies whenever the page required login, but admins can choose to make it work in the login page too or at any page.

Cookies stored by this plugin expires if the user normally logged out.

Sessions are looked up through the Moodle session manager, so any session store (database, redis, ...) works on Moodle 4.4 and later. Older versions fall back to the sessions table.

## Settings ##

- **Apply for login page**: also log the user in again when they open the login page.
- **Login the user from any page**: also check on pages that call require_login() for courses that allow guests.
- **Cookie lifetime**: how long the relogin cookie is kept (default 30 days). The user is only logged in again while the session itself has not timed out, so set `sessiontimeout` accordingly.

## Logs ##

Every automatic login triggers the event `\auth_relogin\event\user_relogged_in`. The standard "User has logged in" event of that login carries `extrauserinfo.method = auth_relogin`.

## Changes ##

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
