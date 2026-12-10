# Troubleshooting

Do not disable authorization, host-key validation or firewall controls to
resolve a failed scan. Start with the [operator setup](remote-scanner-setup.md)
and [user guide](user-guide.md).

| Symptom | Meaning and resolution |
|---|---|
| TLS/SSH options missing | Remote scanning is off by default. Ask the host operator to configure the opt-in overlay and recreate web/monitor/scanner as documented. |
| Scope or mode not supported | For managed TLS/SSH choose Authorized endpoint in Assets; Isolated lab and Local host are not valid for these managed modes. |
| Target protocol mismatch | Check that the Asset protocol and Authorization mode match and remote scanning is enabled. |
| Invalid SSH public host key: host key is required | Obtain the actual target public host key through a trusted channel; paste the full key type and base64 data, not the fingerprint or private key. |
| EgressDenied: egress not authorized: not_approved | The host helper has no applicable current approval for the exact IP and TCP port. Ask the host operator to inspect approvals and approve only the authorized endpoint. |
| ReauthorizationRequired | Review current asset, expiry, revocation, target snapshot and policy; create a fresh authorization when required. |
| Host key mismatch | Stop and independently verify the server identity or legitimate key rotation. Never blindly replace the pinned key. |
| Kernel enforcement unavailable | Check both firewall layers, helper status freshness and probe health. Do not remove enforcement or retry until repaired. |
| No TLS or SSH scan reports available | CBOM is empty until a TLS/SSH report is stored. Full Lab Assessment alone does not populate it. |
| Inventory unavailable for this report | Stored evidence could not be converted. Preserve the report and investigate its format; do not fabricate inventory. |
| HTTP 403 on CBOM | Staff access and scans.view_scan permission are required. Ask an administrator for appropriate access. |

## Operator diagnostics

From the trusted release checkout, use the same Compose project and files as
the active deployment:

```sh
QA_SCANNER_OPT_IN=1 docker compose -p quantumagility-selfhost \
  --env-file .env.selfhost -f compose.selfhost.yaml \
  -f compose.scanner-optin.yaml --profile remote-scanner --profile monitoring ps

sudo systemctl status qa-firewall.service qa-egress-helper.timer qa-egress-helper.path
sudo python3 -I /usr/local/lib/quantumagility-egress/qa_egress_helper.py status
sudo python3 -I /usr/local/lib/quantumagility-egress/qa_egress_helper.py list
```

The status must show host_table and netns_table true and a fresh checked_at
timestamp. Check the exact IP/port, approval lifetime, protected networks,
routing and service availability. Inspect project-specific logs locally.
Do not publish raw logs, policy files, approval lists, credentials or
unredacted reports in public issues. Report the release version, sanitized
error and reproduction steps instead.
