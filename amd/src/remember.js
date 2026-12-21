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

/**
 * Adds a "Keep me logged in" checkbox to every login form of the page, whatever the theme.
 *
 * A login form is any form posting to login/index.php that has a password field.
 * Forms added later (popups, lazy loaded blocks) are handled too.
 *
 * @module     auth_relogin/remember
 * @copyright  2026 Mohammad Farouk
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

let config = null;
let counter = 0;

/**
 * Whether the form is a Moodle login form.
 *
 * @param {HTMLFormElement} form
 * @returns {boolean}
 */
const isLoginForm = (form) => {
    const action = form.getAttribute('action') || '';
    return action.indexOf('/login/index.php') !== -1
        && form.querySelector('input[type="password"]') !== null;
};

/**
 * Build the checkbox wrapper.
 *
 * @returns {HTMLElement}
 */
const buildCheckbox = () => {
    counter++;
    const id = 'auth_relogin_remember_' + counter;

    const wrapper = document.createElement('div');
    wrapper.className = 'auth-relogin-remember form-check mb-3';

    const shown = document.createElement('input');
    shown.type = 'hidden';
    shown.name = config.fieldshown;
    shown.value = '1';

    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.className = 'form-check-input';
    checkbox.name = config.field;
    checkbox.id = id;
    checkbox.value = '1';
    checkbox.checked = !!config.checked;

    const label = document.createElement('label');
    label.className = 'form-check-label';
    label.htmlFor = id;
    label.textContent = config.label;

    wrapper.append(shown, checkbox, label);
    return wrapper;
};

/**
 * Add the checkbox to one form, once.
 *
 * @param {HTMLFormElement} form
 */
const enhanceForm = (form) => {
    if (form.dataset.authReloginRemember || !isLoginForm(form)) {
        return;
    }
    form.dataset.authReloginRemember = '1';
    const wrapper = buildCheckbox();

    // Prefer right after the block holding the password field, then before the submit button.
    const password = form.querySelector('input[type="password"]');
    // Outer blocks first: a show-password toggle wraps the field in an .input-group inside its block.
    const passwordblock = ['.login-form-password', '.form-group', '.mb-3', '.input-group']
        .map((selector) => password.closest(selector))
        .find((block) => block && block !== form && form.contains(block));
    if (passwordblock) {
        passwordblock.after(wrapper);
        return;
    }
    const submit = form.querySelector('[type="submit"]');
    if (submit) {
        const submitblock = submit.closest('.form-group, .mb-3, .login-form-submit') || submit;
        if (form.contains(submitblock) && submitblock !== form) {
            submitblock.before(wrapper);
            return;
        }
    }
    form.append(wrapper);
};

/**
 * Add the checkbox to all login forms inside a root element.
 *
 * @param {ParentNode} root
 */
const enhanceAll = (root) => {
    if (root instanceof HTMLFormElement) {
        enhanceForm(root);
        return;
    }
    root.querySelectorAll('form').forEach(enhanceForm);
};

/**
 * Initialise.
 *
 * @param {Object} options
 * @param {string} options.label The checkbox label.
 * @param {boolean} options.checked Initial state.
 * @param {string} options.field Checkbox name.
 * @param {string} options.fieldshown Hidden field name telling the checkbox was shown.
 */
export const init = (options) => {
    if (config !== null) {
        return;
    }
    config = options;
    enhanceAll(document);

    const observer = new MutationObserver((mutations) => {
        mutations.forEach((mutation) => {
            mutation.addedNodes.forEach((node) => {
                if (node.nodeType === Node.ELEMENT_NODE) {
                    enhanceAll(node);
                }
            });
        });
    });
    observer.observe(document.body, {childList: true, subtree: true});
};
