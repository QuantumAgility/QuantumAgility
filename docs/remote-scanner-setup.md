# Remote Scanner Setup

Remote TLS and SSH scanning is optional and disabled by default. Only a trusted
host operator with Docker and root access may enable it. Application staff
authorization and root-owned target approval are separate requirements.

## Prerequisites

Use a Linux host with Docker Compose v2, systemd, Python 3, nftables, iproute2,
util-linux (nsenter) and conntrack. Review [network enforcement](network-enforcement.md)
and [probe isolation](probe-engine.md) first. Back up existing configuration and
database, check bridge/subnet conflicts and schedule an approved change window.
Use the same verified release for all three images and the helper. Do not expose
the dashboard publicly without appropriate HTTPS and access controls.

## Configure and enable

1. Complete the default self-hosted setup from the README. From the trusted
   release checkout, prepare deploy/network-policy.json using
   deploy/network-policy.example.json as a template. Replace its example
   subnets with the actual deployment networks (including 10.250.10.0/24,
   10.250.11.0/24 and 10.250.12.0/28 for the default Compose configuration).
   Include all Docker, host management and VPN networks. Keep private target
   networks empty unless explicitly required and approved.
2. Install the root helper (this does not start services or change firewall rules):

   ```sh
   sudo sh deploy/egress/install.sh "$PWD"
   ```

3. Prepare /etc/quantumagility/egress-policy.json from
   deploy/egress-policy.example.json. Replace the example uplink and protected
   networks with actual host values; keep the probe and bridge addresses aligned
   with Compose. Use root-owned, non-symlink files and directories, with policy
   mode 0644 and no group/world write permissions. Do not commit real policies,
   credentials or approvals to Git. Never overwrite an existing policy blindly.
4. Ensure quantumagility:selfhost, quantumagility-probe:selfhost and
   quantumagility-probe-netns:selfhost are the verified release images.
   Start the host firewall before starting the optional scanner:

   ```sh
   sudo systemctl enable --now qa-firewall.service
   sudo systemctl enable --now qa-egress-helper.path qa-egress-helper.timer
   ```

5. Validate the effective Compose trust boundary before deployment:

   ```sh
   QA_SCANNER_OPT_IN=1 docker compose -p quantumagility-selfhost \
     --env-file .env.selfhost -f compose.selfhost.yaml \
     -f compose.scanner-optin.yaml --profile remote-scanner --profile monitoring \
     config --format json | python3 tools/check_egress_trust_boundary.py
   ```

   If validation fails, stop and investigate. Then start the services:

   ```sh
   QA_SCANNER_OPT_IN=1 docker compose -p quantumagility-selfhost \
     --env-file .env.selfhost -f compose.selfhost.yaml \
     -f compose.scanner-optin.yaml --profile remote-scanner --profile monitoring \
     up -d --no-build
   ```

6. Verify service health and root helper status:

   ```sh
   sudo python3 -I /usr/local/lib/quantumagility-egress/qa_egress_helper.py status
   ```

   Both host and namespace enforcement must be ready. If not, do not launch
   scans. The probe fails closed when enforcement is unavailable.

## Authorize a target

Only scan explicitly authorized systems. Create a remote Asset in the web
workspace with its exact IPv4 address, protocol and TCP port; for TLS supply
the intended server name where applicable, and for SSH pin an independently
verified host key. Create a matching time-limited Authorization. The host
operator must separately approve the exact IP and port using the installed
root helper's approve command with --ip, --port, --days, --reference and
--approver. Use the helper's list command to inspect approvals and revoke --id
to revoke them. Private targets also require the applicable private-network
policies and application approval. See the network enforcement guide.

For example, after confirming the endpoint owner's permission, set TARGET_IP
to the actual approved IPv4 address and TARGET_PORT to its actual TCP port.
The following commands require host root access (not Django admin access):

```sh
# Replace the placeholder values before running.
TARGET_IP='REPLACE_WITH_APPROVED_IPV4'
TARGET_PORT=443
sudo python3 -I /usr/local/lib/quantumagility-egress/qa_egress_helper.py approve \
  --ip "$TARGET_IP" --port "$TARGET_PORT" --days 1 \
  --reference 'APPROVED-TICKET' --approver 'AUTHORIZED-OPERATOR'
sudo python3 -I /usr/local/lib/quantumagility-egress/qa_egress_helper.py list
```

For SSH, use its actual port (commonly 22). Replace the ticket and approver
with real approval details. Keep the returned approval ID for revocation:

```sh
sudo python3 -I /usr/local/lib/quantumagility-egress/qa_egress_helper.py revoke \
  --id 'REPLACE_WITH_APPROVAL_ID'
```

See the [User Guide](user-guide.md) for exact Asset fields, SSH public host key
instructions and CBOM exports.

In Overview, select Authorized TLS or Authorized SSH and the matching
authorization, then Start test. Enabling the feature alone grants no target
access. Kernel grants are short-lived and released after the job.

## Disable

Stop new scan submissions and disable the opt-in for web and monitoring.
Stop scanner and probe execution before removing any enforcement layer.
Use the same Compose project and files as above:

```sh
QA_SCANNER_OPT_IN=0 docker compose -p quantumagility-selfhost \
  --env-file .env.selfhost -f compose.selfhost.yaml \
  -f compose.scanner-optin.yaml --profile remote-scanner stop scanner probe

QA_SCANNER_OPT_IN=0 docker compose -p quantumagility-selfhost \
  --env-file .env.selfhost -f compose.selfhost.yaml \
  -f compose.scanner-optin.yaml --profile monitoring up -d --no-build
```

Confirm no queued/running remote jobs remain (cancel or resolve them as needed).
Keep the firewall and helper in place unless performing the ordered rollback
in [network enforcement](network-enforcement.md#8-rollback). Never remove
enforcement while a probe is running. Use the explicit opt-in overlay and
intended setting on subsequent deployments; the shell variable is not persistent.

## Troubleshooting

Missing TLS/SSH menu options mean the web service has not been opted in.
Check the effective configuration and recreate the web service with the overlay.
Visible options do not prove that the worker, helper or kernel layers are ready.
A denied target, expired approval or missing enforcement is a reason to stop
and correct configuration, not to disable safeguards.


See [Troubleshooting](troubleshooting.md) for specific errors and diagnostics.
