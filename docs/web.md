# The web interface

For people who won't use a command line. Install the extra and start it:

    pip install -e '.[web]'
    checker web

The first time, it prints a link that works once, for an hour. Open it and create your
account. Each restart replaces the link until an account exists. After that, sign in at the
address it prints.

So far it shows the fleet, most worrying first ([the fleet at a glance](report.md)). A server
reads as having no strong signs only if its score is Low and nothing else is wrong: an open
threat, serious problems, warnings from the check before, missing logs or a stale result all
take that away. Pages that show results only read: the evidence store is opened read-only.

**Checks** starts a check from a page and shows how it's going. It's the same run as `checker run
--unattended`, in a process of its own: it collects, analyzes, writes a report, purges what has expired
and sends any notification. Above its output, the page sums it up: its state, how long it has taken,
how many servers are done and its last step (an analysis or AI advice shows its state and time). It
updates every 30 seconds, landing at the newest output, or at the rate each person chooses on the page
(every 15 seconds to every 2 minutes, or only when they press Refresh), kept with their account and
also chosen on the Checks page. A screen reader starts reading again at each update, so with one, choose
Refresh.
You can leave the page while it runs, and anyone with full access can stop it: what it has collected so
far is kept and recorded, so a purge can find it. One check runs at a time, including
any on a timer, and one still going after 4 hours is ended, since it may be waiting for a prompt nobody
can answer. A restart of the web server stops a check that's running, keeping what it collected. A server's page can also work its
results out again from what was last collected, connecting to nothing, which is useful after a threat
update.

A server that logs in with a typed password or uses sudo's asks for it on the page. It goes to that one
check and isn't kept. One that uses a password in the system's keyring, or a key file with no passphrase,
just runs. One that needs the SSH agent works only if the server was started where it can reach one, and
the page says why not if it can't. If an agent asks for a passphrase, nobody sees the request: use a key
already unlocked, or Stop the check.

Each server has its own page. It opens on what happened, in order: the logged steps behind its
findings, each to the second with the time since the step before, so the pace shows. A finding about
a change, with no logged time of its own, sits between the two checks it fell between; anything else
the check saw with no time of its own, such as a program running then, is at the end, as seen at
that check; and a step that's part of a pattern says so. Past 100 steps they are in pages, and a
finding's "in order" link opens the page its first step is on. A switch at the top goes to what was found,
and under each finding the excerpts it rests on, each with its source, time and finding number (a
long line wraps, or scrolls sideways with "Show each on one line"), and for whoever looks into it, the
collection's fingerprints and record of custody. A server with no step tied to a finding rated above
For information opens on what was found, with its steps a switch away. Pages show what is stored,
and if part of a check's details isn't stored they say so. Text from a server is boxed apart, since
an intruder could have written it.

Each server's page, from a demo fleet of throwaway servers attacked on purpose. These are real
results from this tool, with addresses replaced:

![A server's page](screenshots/host.png)

![Known threats](screenshots/threats.png)

To take them again: `tests/integration/demo.py up --days N` runs the demo fleet's story on
throwaway servers, `demo.py save DIR` brings its data down, and `tests/integration/screenshots.py
--dataset DIR` photographs it, as the pages were when it was saved. It works on a throwaway copy, so the saved folder is only read.
Every page is scrubbed of the demo's addresses and any public address on its way to the browser,
and the run stops if any survive.

## Where it listens

By default, on this machine only (`127.0.0.1:8088`). Anyone with an account on this machine
can reach that address, which is why it asks for a login even there.

- **Behind a proxy on this machine** that provides https (Caddy, nginx):
  `checker web --public-url https://checker.example`. Only that address is accepted, and cookies
  are sent only over https. The proxy must do two things. It must add the client's address as the last
  entry of `X-Forwarded-For`, which Caddy and a normal nginx setup do. And it must send the secret in
  `keys/web-proxy-secret.txt`, made the first time you start it this way, in the header
  `X-Checker-Proxy-Secret`, replacing anything a client sent under that name. It should also buffer
  request bodies. In Caddy:

  ```
  {
      admin unix//var/lib/caddy/admin.sock
  }

  checker.example {
      reverse_proxy 127.0.0.1:8088 {
          header_up X-Checker-Proxy-Secret "the secret"
      }
  }
  ```

  In nginx, where setting one of these in a block drops any set further out, so they go together:

  ```
  location / {
      proxy_pass http://127.0.0.1:8088;
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Checker-Proxy-Secret "the secret";
  }
  ```

  Any request without the secret is refused, so someone with an account on this machine can't connect to
  the tool's port directly and claim a false address. That's only as strong as the secret, so on a machine
  others can sign in to:

  - Move Caddy's admin port to a socket in a folder only its account can write to, as above. By default
    any local user can read and change its whole settings on that port, secret included, with no
    password. Don't use `admin off` for this: `caddy reload` then sends the settings to the default port,
    where a local user could be listening.
  - Keep the proxy's settings file readable only by those who run it (Caddy keeps its own copy, called
    `autosave.json`, that way), and don't turn on Caddy's `debug` option, which writes the secret to its
    log.
  - Keep the tool running. While it's stopped, a local user could listen on its port and receive what the
    proxy sends, including passwords and the secret.

  To change the secret, delete the file, restart, and put the new one in the proxy. Only Caddy has been
  tried this way; the nginx block follows its documentation.
- **From other machines, without a proxy:**
  `checker web --bind 0.0.0.0:443 --tls-cert CERT --tls-key KEY --public-url https://checker.example`.
  It refuses to listen beyond this machine without TLS, and refuses an http address for another
  machine, since logins and evidence would cross the network unencrypted.

**Decide what's normal** on a server's page is for the two choices that can hide a real change, so each
shows what it would hide first, and takes your password, and a code if two-factor is on. It's worked out
again when you confirm it: if that differs from what you saw, you're asked to look again.

- **Accept how it is now.** The latest check becomes the baseline, with your reason, so what changed since
  the old one stops being reported as changed. It has to be the check you were shown: a newer one means
  looking again. A server assessed High or Critical gets a warning, not a refusal, since you may know why.
- **The AI advisor's whitelist rules.** A rule hides findings from then on. Each shows what it would hide
  in the last 30 days' results that could be compared, on every server it would reach, and says how many
  that was. It can't be approved if a server it reaches has no check, or its latest can't be compared; if
  it would hide a critical finding; if a server it reaches is assessed High or Critical or has a chain of
  findings; or if it's a rule for a check only ever written by hand, has no narrowing, has expired or lasts
  over 90 days. An approved rule goes in the same
  file you'd edit by hand ([whitelists](whitelists.md)), in your name, with what's already there left as it
  was; if the tool can't add to that file safely, it says so and changes nothing. Refusing one takes it out
  of the proposals, and a file that can't be read can be discarded. If the advisor is on, you can ask it for
  rules from there, with your password since that costs money. A request that may cost more than
  `advisor.max_cost_per_run`, or whose price isn't known, isn't sent, and the page says so.

Decisions take effect the next time results are worked out.

## What it keeps

`web.db` in the checker's home, owner-only, or the store's PostgreSQL database if it has one
([postgres.md](postgres.md) says who can read it there): accounts with hashed passwords, two-factor secrets and
recovery codes, sessions, failed
logins for the last 15 minutes with their usernames and addresses, the times of wrong passwords and codes (never what was typed), when the latest 50 checks started from a page ran and how they ended, and the activity record below.
What a check reports while it runs, which can quote an error a server sent but not findings or passwords,
stays in the web server's memory, and goes when it restarts. No evidence is ever copied
there. `keys/web-secret.txt` signs sessions; deleting it signs everyone out. Behind a proxy, `keys/web-proxy-secret.txt` holds what it sends. Evidence is decrypted
in memory for each page, with the same key the command line uses, and pages tell browsers not to
keep them. There is no access log; only errors in the tool itself go to its standard error.

## The activity record

The Activity page lists who signed in and out, who viewed which server's results and evidence, and each
action taken from these pages, with when and from which address. It's permanent and append-only, in the
tool's own words, and holds no evidence. It tells you what happened; anyone with full control of this
machine could still alter it, so it isn't protection against that. If an action can't be recorded as
started, it doesn't happen. A line that says started with no result after it means the tool stopped, or
couldn't write down how it ended, so check what it did.

Viewing results and evidence goes ahead even when the record can't be written, for example on a full
disk, since you may need them most then. That leaves a line on the tool's standard error instead. Signing
out goes ahead too, but on a full disk it only clears this browser: the session stays valid on the server
until it expires, up to 8 hours, and the page says so. `checker web-password` ends it once there's space.

Anything that changes what later findings mean, or removes data, needs your password again, even
when you're signed in: given in the last three minutes, in this browser. Signing in counts. Outside
those minutes, the button you pressed takes you to a page that asks for it, then does what you
asked; for three minutes after, nothing asks again, so adding a server and connecting it takes it
once. Forms don't carry password boxes of their own. A new password is the exception to carrying
the form on: it never goes into a page, so outside those minutes changing your password asks for
the current one first, then takes you back to type the new one. Signing out ends those minutes. Five wrong
passwords sign that session out. With two-factor sign-in on, it asks for a code from your phone too,
and your browser's password manager may fill the password in for you. Without two-factor, the
password is all that stands between a signed-in browser left open and these actions, so password
managers are asked not to fill it in; but some still do, so don't leave a signed-in browser open.
For three minutes after you give it, nothing stands in the way, so sign out or lock the screen when
you step away.

## Two-factor sign-in

Signing in can take a six-digit code from an authenticator app as well as your password, so a stolen
password isn't enough. Any app that does time-based codes works.

- **When it's required:** whenever another machine can reach the server, which means it listens beyond
  this machine or its `--public-url` isn't a name on this machine (`localhost`, `*.localhost`, a loopback
  address). Until an account has set it up, it can't see anything.
- **When it's optional:** when only this machine can reach the server. Every page asks you to turn it on
  until you do, because anyone with an account on this machine can reach that address too.
- **Lost your phone?** You get ten recovery codes when you turn it on, each good once, and they're shown
  only then. Pages remind you until you say you've saved them. It takes one to sign in without your
  phone and another to change anything, unless it was your last. If they're gone too, whoever owns the
  checker's home can run `checker web-password USERNAME` and then `checker web-two-factor-off USERNAME`
  on this machine, in that order, since anyone who knows the old password could otherwise set it up as
  theirs. Both end the account's sessions, and the activity record notes them.
- **Someone may have your password** if a sign-in asks for a code when you never set it up, if setup keeps
  saying it has ended, if you're told to wait after wrong codes you didn't type, or if the Activity page
  shows them. Each wrong code makes the next try wait longer, up to about 9 minutes, even with the right
  code, so anyone with the password can slow you down. On the machine, as the user who runs the tool, run
  `checker web-password USERNAME`, which ends that and their sessions. If you still can't get past the
  code, because they set it up with their phone, run `checker web-two-factor-off USERNAME` next.
- **Moving to a new phone:** Sign-in security, in the menu, turns it off so you can set it up again.

With two-factor on, anything that asks for your password again asks for a code as well. A code works
only once, so after using one, wait for the next. Five wrong codes end the session. With a stolen
password, someone can try about 170 codes a day before that wait stops them, each one shown on the Activity
page, so don't leave wrong codes you didn't type unexplained. The secrets and recovery codes are stored readable in `web.db`, since the tool has to check against them: treat a
copy of that file or database, or a backup of it, as you would a password.

## Starting checks

One check, analysis or request for AI advice runs at a time, and each person can start 30 of them in an
hour. Checking all your servers counts as one, and one that didn't start doesn't count. A check reaches every server it names, and advice may
cost money, so this limits what a stolen session can do. A daily check and the command line don't count.

## People and what they may do

The first account has full access. Manage, then People, adds others. There are two kinds of account:

- **View only** sees every server's results and evidence, the checks that ran, and the activity record,
  and changes nothing but its own password and two-factor sign-in.
- **Full access** can also start checks, change servers and settings, decide what's normal, delete
  evidence, and add or remove people.

Results describe weaknesses an attacker could use, so give even a view-only account as you would the
evidence itself. Pages a view-only account can't use aren't shown to it, and if it asks for one anyway
it's refused, and an attempt to do something goes in the activity record.

To add someone, choose a name and what they may do. You get a link to give them in a way only they can
read. It works once, within 24 hours, and they choose their own password with it, so nobody else ever
knows it. The link is shown once and only its hash is kept. Whoever gets the link first becomes that
person, and when the interface can be reached from another machine they must then set up two-factor
sign-in.

Each person's page can change what they may do, which applies straight away even if they're signed in.
It can make a new link when a password or phone is lost, which signs them out and clears their password
and two-factor sign-in until they use it. And it can remove them. A removed person can't sign in, and
their name stays taken and listed, since the activity record names them by it. Nobody can do any of this
to their own account, so there's always someone left with full access. Anyone can change their own
password under Sign-in security.

Someone with full access could make a new link for someone else and use it themselves. The activity
record shows who made each link, so look there if a person says they didn't do something.

The activity record names the person signed in. So do the store's own records of what they did, such as
`checker config history` and a bundle's custody: there they appear as `sam (web interface)`, and a daily
check, or anything run on the command line, still appears under this machine's account.

## First setup

The first time `checker web` starts, in an empty home, it sets itself up: an evidence key, a database,
nothing optional collected and the AI advisor off. It prints where the key is and the one-time link for
the first account. If settings go missing from a home with an evidence key in it, it keeps that key, so a
backed-up key is enough to start again, and goes back to those same settings. With stored evidence and no
key it refuses, and asks for the key: a new one couldn't read what's stored. `checker init` is still there
for anyone who wants to answer its questions first, or keep the private key elsewhere (`--recipient`).

The First setup page then goes through what's next, working out where you are from what's really there:
back up the evidence key, choose what's collected, make this machine's key, add a server, run the
commands it gives you on that server, confirm its identity, and run a first check. Each step still to do
says what you need, what to do and what happens next, with the longer explanation folded under it; a
warning stays in sight.

- **The evidence key** has a page of its own, under Manage. A person with full access confirms with their
  password, and a code if two-factor sign-in is on, and the key appears as one line to paste into a password
  manager. Each showing goes in the activity record, naming the key by its public half, and the key can be
  shown again the same way. It isn't offered as a download: a copy in a browser's downloads folder is a worse
  place for it than where it already is. The page also says where the file is, for anyone who would rather
  copy that, and what losing this machine means: the tool doesn't back up the evidence itself, so each
  server's history goes with the machine, and the tool starts again from what each server looks like the day
  it's next checked. A hosting provider's machine backups hold the key and the evidence together, so they
  need protecting like the evidence.
- **This machine's key** is made only when you ask, in `keys/scanner_ed25519`, readable only by the tool's
  account. It has no passphrase, so daily checks can use it, which makes that file a credential for
  acting as an administrator on every server that accepts it. It's never replaced by the page.
- **The commands** depend on the server's "Its account" setting, which Add a server fills in. For a new,
  plainly named account logging in with a key file, they make it with one sudo rule, and stop without
  changing anything if that account already exists. For an account already on the server, or root, they
  add this machine's key beside its other keys, after checking that the account can run Python through
  sudo, or that root may sign in over SSH; taking it away removes only that key. For a new account that
  needs a sudo password, they ask for that password on the server, twice, before making anything, and set
  it with `chpasswd`; it's typed back on the page with what they printed, and kept or not, as chosen. Its
  key can't be limited to one program, since each check's sudo prompt is its own, so its sudo rule allows
  Python with `-c` instead. For anything else, the page says so and
  points to its Help page, which has the steps for setting the account up by hand (and
  [setting up a scanner account](scanner-account.md) has them in full).
  They can limit the key to this machine's address. On a machine the installer set up for use from itself
  alone, usually a PC, the page warns that such an address can change, and that every server limited to it
  then refuses the key until an administrator there changes the address in the key's line in the account's
  `authorized_keys` file, or takes the account away and sets it up again; the new-account setup commands
  alone stop when the account already exists, while those for an account already on the server, or root,
  replace this machine's key's line when run again with the new address.

`tests/integration/first_setup_proof.py` runs the whole path against a real sshd in a container.

## Managing servers

The Manage page lists every server, and adds, changes and removes them. Each of those needs your
password again, and a code if two-factor sign-in is on, and goes in the activity record. A change to
a server's settings also goes in `checker config history`, as `hosts.<name>` with what changed, and
so do adding and removing one, with its settings.

Add a server first asks which set-up fits the server: a new account just for this tool, with sudo
and no password (recommended); a new account that needs a password for sudo; an account that already
exists and needs one; or signing in as root. Each is its name and one sentence, with what it's good
for and what it costs under More about this choice, and Help compares them. Then it asks only for what
that set-up leaves open, with this machine's key. For an existing account that's its name and
password, and whether to save the password on this machine, in a file only the tool's account can
read, so scheduled checks can run, or to be asked at each check. "Set every detail yourself" is the
full form, for an SSH agent, a password login or a key of your own.

A server not connected yet shows Connect this server on its page, in two steps. The first asks where
this machine's key may sign in from. It's filled in with the address this machine uses to reach that
server, from the system's own routing (an IPv6 address as its /64, since that address changes now
and then). A server given by name is looked up first, so that's one question to this machine's DNS
resolver; nothing else is contacted. It's filled in only when all of the name's addresses are
reached from the same address of this machine's, and otherwise starts empty and says why. It takes
one address or a range
written with a slash (the widest is /16, or /48 for IPv6). "From any address" is the other choice,
marked not recommended. On a machine behind a router the address can't be known locally, so the box
starts empty and, for a server reached over IPv4, Find it for me asks api.ipify.org, once, only when
pressed. The second step is the
commands to paste on the server, with that address in them. A server that signs in with an SSH
agent gets a box first for the public half of the agent's key (the line in its `.pub` file, or
from `ssh-add -L`): it's kept with the server's settings as `agent_key`, after your password, since
the commands install whatever key is set there. A key file with a passphrase gets no commands, as
no unattended check can type the passphrase. Where no commands fit the server, such as one that
logs in with a password, Connect this server says why and what to change, and its key can still
be confirmed by asking the server for it.

A server's name can't change, since its results are filed under it. Adding a name that has earlier
results takes saying it's the same server, because new results would be compared with the old ones.
Removing a server stops its checks and keeps its results, until a purge after their retention period or
you delete them.
Its whitelist rules and confirmed key stay too, and a name with rules kept counts as earlier results.

A group exists while a server is in it. There's no separate list of groups to keep up. Moving a
server into a group brings in that group's whitelist rules and threat update settings, and those
can hide findings.

### Confirming a server's identity

A server can't be checked from these pages until its SSH host key is confirmed, so that nothing is sent to a machine
pretending to be it. The page asks the server which kind of key it has and gives you a command to
run on the server. Paste what it prints, and the tool compares that with a fresh answer from the
server. The page doesn't show the fingerprint it received until then: copying it from here into the
box would prove nothing, because someone in the middle would have sent it.

Run the command on the server itself, from its provider's console or through someone who already
looks after it. A key that differs from the one confirmed before gets a warning, and replacing it
takes saying that you know why it changed. Keys are kept per address, so a new address or port needs
confirming unless a server there has been confirmed already.

Asking for a key and comparing it are the only things on these pages that contact a server, and only
one in the list. Keys listed in the file by hand as hashed lines aren't recognized by these pages:
keep to the keys the tool wrote there.

## Threat updates and settings

Manage also gets the latest threat updates, stops using one and puts it back, and chooses which apply
to all servers, a group or one server. Getting updates contacts only the source in the settings, takes
only what a trusted key signed, and needs no password, like starting a check. It can also stop using an
update, if its publisher withdrew it or its signing key is no longer trusted, and the page says so. It
applies the next time results are worked out. The rest needs your password again.

The Settings page covers what's collected, how long it's kept, the starting estimate and the AI
advisor. Several changes saved together go in or fail together, and each is in `checker config history`.

Some things stay on the command line, and the pages only say whether they're set, never what they say:

- what runs a command on this machine: the notify command, and an API key read by running a command;
- what sends data or keys to another address: another advisor server, a second model for declined
  requests, and another source of threat updates;
- adding a threat update from a file, and trusting your organization's own signing key.

From a form, these would let anyone with an account run programs here, collect the API key, or choose
who may sign what the tool believes.

## Updates

Manage → Updates says which version this machine runs, whether a newer release exists, and installs it. Once a
day, when someone with full access opens a page, the web interface asks GitHub for the public list of releases
and downloads the signed descriptions of the newest one and of those you skipped; nothing from that list is
trusted until the release key's signature on the description checks out, and nothing about this machine is
sent. The setting `updates.check` turns the daily check off; the page's own button still works. A newer
version is announced on every page to people with full access, in the warning style when it, or a release you
skipped, is marked as a security fix. A machine on a final version isn't offered pre-releases, which is read
from the signed description the installer kept beside the running version.

Installing needs the password again, and a code if two-factor sign-in is on, and goes in the activity record
as `started an update`. The web interface fetches the release and its dependencies as the tool's own account,
checks them, and writes a request; a root service checks everything again from scratch and installs it
([installing](install.md#updating) says how, and what happens when the new version doesn't answer). The web
interface restarts, so everyone is signed out for a moment, and the page then shows the outcome. A request the
service hasn't acted on can be taken back from the page.

## Checking every day, and deleting evidence

Manage can set a check to run every day at a time you choose, and stop it. That's the same run as
`checker schedule install`: it checks every server, works out results, writes a report, and deletes what's
past its retention period. It uses a timer on this machine, under the account the web server runs as,
and keeps running when the web server is stopped, until someone stops it. On Linux that needs the
account's own systemd to be running: lingering keeps it running with nobody logged in (the installer
turns it on), and without it a web server started as a system service can't set the timer. On a Mac it runs only while someone is logged in there. The page says so, and lists servers
a daily check can't reach.

Manage can also delete stored evidence, for one server, before a date, or past its retention period. It
shows what would go first, then needs your password and the word `purge` typed. If what would go has
changed since you looked, it asks you to look again. It won't start during a check started from a page,
a daily check, or `checker run`. The record of what was deleted stays. See [retention](retention.md).

If you think a server was broken into, stop the daily check and raise the days kept in Settings: a daily
check, and any check started from a page, delete what's past them.

## How it protects you

- **Two-factor sign-in,** above. With only a password so far, nothing opens but the second step, or
  setting it up if that's still to be done.
- **Passwords:** at least 12 characters, not common, not all digits, not like the username. Five
  failed logins for a name from one address, or twenty from one address, stop further tries from
  there for 15 minutes, even with the right password. Everyone connecting from this machine counts as one
  address, with or without a proxy, or a few if it has several network addresses, so another local user
  could lock you out for that long. If you lose a
  password, `checker web-password USERNAME` sets a new one and notes it in the activity record. Don't
  delete `web.db` for this: the activity record goes with it.
- **Host text is treated as hostile.** A compromised server can put anything in its logs, and that
  text reaches a signed-in browser. Everything printed is escaped, invisible characters are shown,
  and the content security policy allows no scripts at all and nothing from other sites.
- **Sessions** last 8 hours or until the browser closes. Cookies can't be read by scripts or sent
  from other sites.
- **Light or dark** follows the browser's own setting until someone picks one with the switch in the
  top bar. The choice is kept in a cookie of its own in that browser, for a year, holding only `light`
  or `dark`, and nowhere on the machine. The switch is a plain form, so pages still run no script.
- **Nothing is fetched from elsewhere:** no analytics or content delivery networks. The font,
  Atkinson Hyperlegible from the Braille Institute, ships with the tool under the SIL Open Font
  License (`checker/web/static/fonts/OFL.txt`).
  The icons are drawn in the pages themselves, and the Coil mark and favicon are NouriLoop LLC's.

The name shown can be changed with the environment variable `CHECKER_PRODUCT_NAME`.
