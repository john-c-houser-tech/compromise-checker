# authselect templates (test data)

The `sssd` profile's PAM and nsswitch.conf templates from Rocky Linux 9's signed `authselect-libs` packages,
1.2.6-3.el9 and 1.2.7-1.el9 (`/usr/share/authselect/default/sssd/`), unchanged. Each file's
SHA-256 is the one the package's signed header lists. The checker's tests render them as
authselect does and compare with the files the deploy-day golden case collected
(`tests/test_authselect.py`).

authselect is Copyright Red Hat, Inc. and its contributors, licensed under the GNU General
Public License version 3 or later: <https://github.com/authselect/authselect>.

`user-nsswitch.conf` is glibc's own `/etc/nsswitch.conf` from Rocky Linux 9's signed
`glibc-2.34-283.el9_8` package, unchanged (its SHA-256 as that header lists). The deploy-day
Rocky image's `/etc/authselect/user-nsswitch.conf` is this file but for its `passwd` and
`group` lines, maps the profile sets, which authselect leaves out: so built from either, the
generated nsswitch.conf is the server's, byte for byte (the golden case). glibc
is licensed under the GNU Lesser General Public License version 2.1 or later.
