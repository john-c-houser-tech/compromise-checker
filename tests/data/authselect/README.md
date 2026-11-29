# authselect templates (test data)

The `sssd` profile's PAM templates from Rocky Linux 9's signed `authselect-libs` packages,
1.2.6-3.el9 and 1.2.7-1.el9 (`/usr/share/authselect/default/sssd/`), unchanged. Each file's
SHA-256 is the one the package's signed header lists. The checker's tests render them as
authselect does and compare with the files the deploy-day golden case collected
(`tests/test_authselect.py`).

authselect is Copyright Red Hat, Inc. and its contributors, licensed under the GNU General
Public License version 3 or later: <https://github.com/authselect/authselect>.
