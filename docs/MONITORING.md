# Continuous monitoring

Monitoring is opt-in. Create a disabled plan in Django admin, select an existing
remote TLS/SSH authorization, enter a readiness policy, choose 1, 24 or 168 hours,
then enable it. An active superuser with verified OTP is required for editing.

Run `python manage.py monitor_tick` periodically in the web execution environment
(e.g. every minute using an operator-managed timer). It collects terminal job
results and submits at most one due job using the existing scanner broker.
No timer is installed automatically. The scanner must already be explicitly
enabled and authorized; monitoring never enables it. Busy or orphaned jobs block
new submissions. Missed intervals are not replayed.

Results and local alerts appear at /monitoring/. No email or webhook delivery
is configured. A crash between database commit and broker publication can leave
a queued job requiring existing operator recovery. Disable plans before changing
targets; existing queued jobs are not cancelled by disabling a plan.

Alternatively the self-host Compose file provides an opt-in `monitoring` profile.
Start the monitor service only after deploying the new image and migrations:
`docker compose --profile monitoring up -d monitor` (include the same project,
env-file and compose-file arguments as the existing installation).
It runs every 60 seconds, uses the existing producer credentials and backend
network, exposes no port, and does not activate the remote scanner profile.

## Notification relay
An operator can run `python manage.py monitor_alerts --after 0` to export
a bounded JSON batch. Persist next_cursor only after downstream delivery.
The export omits target addresses and raw evidence. Unprocessed runs block
cursor advancement to avoid skipping late results; orphaned jobs need operator
recovery. The relay is external: no SMTP or arbitrary webhook network access
is granted to the monitoring container.

The optional host-side `tools/monitor_relay.py email|webhook` consumes the JSON
batch on stdin and prints the next cursor only after successful delivery.
Configure the destination through trusted operator environment variables:
QA_ALERT_WEBHOOK (HTTPS only), optional QA_ALERT_TOKEN, or QA_ALERT_FROM,
QA_ALERT_TO, QA_ALERT_SMTP_HOST, QA_ALERT_SMTP_PORT (default 465), optional
QA_ALERT_SMTP_USER and QA_ALERT_SMTP_PASSWORD. TLS certificate verification
is enabled; redirects are refused. Persist the cursor atomically after success,
use a single relay per destination, and expect possible duplicate delivery
after a crash. Never expose the relay to untrusted environment configuration.
