# Process admission and panel rescue

2026-12-07: the operator specified an account limit of 20 processes and warned
that SSH can become unavailable above 19. A read-only server check confirmed
`ulimit -u` is 20. A temporary authenticated HTTPS diagnostic reported PHP SAPI
`fpm-fcgi`, matching non-root real/effective UIDs, and a matching `php-fpm` entry in the account
process table. The diagnostic was removed after the request. This establishes
the PHP worker's account identity, not the identity of the platform's hidden
frontend or master processes. No exhaustion test was performed.

## Startup admission

The shared process guard counts all processes owned by the account, including
PHP, SSH and unrelated applications. It plans no more than 17 processes, leaving
three slots below the platform's 20-process limit. Counts include short-lived
measurement processes and are deliberately conservative:

- Installation, recovery and core launch require five additional slots; a
  measured count above 12 refuses the launch.
- Starting a worker or share watchdog requires two slots; above 15 refuses it.
- PHP checks before spawning recovery, reserving six slots; above 11 refuses it.
- An unknown or invalid process count refuses startup rather than assuming zero.

Admission occurs before the installer performs its existing cleanup, before
recovery work, and again immediately before core/worker/watchdog creation.
An installer download/start failure no longer falls through into subscription
and worker setup. Existing binary names, download sources, removal of runtime
files, HTTPS certificate handling and port setup retain their original behavior.

This is admission control for this script's work, not an account-wide resource
reservation. Another script or PHP request can race the count or start more
processes. It cannot guarantee a total below 20 if unrelated applications create
processes concurrently. No other applications are automatically killed by the
startup guard.

## Failure notices

The background operation writes a sanitized reason into `launch-error.json` in
the protected site data directory using shell builtins. The PHP reader reports
process pressure/count failure on the current pull if it detects it before
launch; an asynchronous failure appears on the next pull. English and Chinese
informational nodes use the existing notice mechanism. They are not proxy
targets or members of routing fallback/test groups.

Retries keep the previous failure visible until a subsequent operation reports
success. The existing 30-second failure retry delay and request coalescing apply.
No secret, command line, raw private log or arbitrary exception is copied into a
notice node. A healthy running core is not stopped to enforce the admission limit.

## Rescue from the management panel

The operator requested a panel-only trigger and both cleanup scopes. The two
forms require the existing management authentication, CSRF token, an explicit
confirmation checkbox and POST. GET, client subscription pulls and shared links
cannot trigger rescue. There is no separate rescue URL.

The PHP worker writes a small request to the protected site data directory; the
existing keepalive reads it during its normal panel checks. It does not launch a
new rescue daemon or an external `killall` process. The shell uses built-in
`kill` to send STOP to selected processes first, then KILL, with up to three
fresh process snapshots to catch remaining children.

**Clean this service** selects the leased core, this site's other worker tasks
and their descendants. **Clean other account processes** also selects other
account applications, including FRPC and scripts that keep creating children.
Both preserve the handling worker, its ancestors, recognizable SSH daemon/login
shell processes and PHP-FPM workers. No other user's processes are enumerated.
Service-only cleanup matches the saved core PID and process start time, so an old
lease cannot target a new process that reused its PID. A direct keepalive start
also passes the process guard before entering its background loop.

Rescue first writes a persistent pause marker. The keepalive and subscription
wake then leave the core stopped until the operator clicks **Resume automatic
operation**. Configuration, credentials, ports and backups are not deleted.
Rescue only signals processes; it does not run the original system reset or
installer. Request nonces prevent replay, requests expire after two minutes,
and the panel rate-limits completed rescues for 30 seconds.

If a management task was interrupted, the resume button rejects the request
while the task record remains. Review the corresponding operation lock, state
and backup over SSH before resolving that interrupted transaction. Do not delete
locks or restore data blindly. A cron job or external supervisor can restart an
unrelated program after rescue and must be handled separately.

## Limits and tests

The webpage must still respond and the keepalive must still be running and able
to reach its poll. A blocked operation can delay the poll. Reading the current
process table requires a process slot; if that is impossible, rescue records a
failure and leaves automatic startup paused. It never signals old cached PIDs,
which might now belong to a new SSH session. This design deliberately cannot
promise recovery from every completely exhausted account.

Tests cover the real admission logic with synthetic counts 12/13, 15/16 and
19/20; invalid count rejection; service/account process selection; parent and
child STOP before KILL; protected SSH/PHP/worker; pause and replay protection;
and refusal to use a stale process table. `tests/processes.sh` passed locally and
on FreeBSD with mocked process listings and signals. No real user's process was
targeted in those tests.

`tests/wake.sh` covers recovery admission and persisted failure reasons. Actual
PHP HTTP router tests cover authentication/CSRF, confirmation, scope validation,
no GET or share trigger, pending-request coalescing, warning persistence during
retry, pause, resume, and successful warning removal. The PHP process-count
function also ran against the actual FreeBSD account table. These tests do not
claim to have executed account-wide kill or exhausted the production server.

Local Edge tests clicked both rescue forms, verified their confirmation and
POST requests, checked the paused state, resumed the synthetic service, and
checked desktop/mobile layout. No production rescue button was clicked.

## Files and rollback

`lib/unbound-process.sh` contains the guards and rescue consumer and is embedded
into both published shell scripts. Launch call sites are in `unbound.sh`,
`unbound_start.sh`, `lib/unbound-secure.sh` and `lib/unbound-shares.sh`.
`lib/php-runtime.php` supplies process admission and notices;
`lib/sub-router.php` supplies authenticated panel submission and display.
The existing builder/workflow includes the new library and synthetic test.

Deployment must back up the worker, site and private state first. Restore the
old scripts and site from that same backup to roll back. If rescue has actually
stopped services, restoring files does not restart unrelated applications;
their operator must choose which to restart. Keep the pause marker until ready
to resume, and verify remaining account slots before starting services.
