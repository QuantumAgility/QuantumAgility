# QuantumAgility User Guide

Start with the default self-hosted installation in the [README](../README.md).
Use an authorized staff account with the required permissions. Remote scanning
requires the host operator to complete [Remote Scanner Setup](remote-scanner-setup.md).
Only assess systems you own or have explicit permission to assess.

## 1. Create an Asset

Open Assets and use the creation form. Scope labels in the web interface are:

| Scope | Purpose |
|---|---|
| Local host | Local assessment outside the managed container scanner |
| Isolated lab | Built-in lab exercises |
| Authorized endpoint | Managed remote TLS or SSH assessment |

For managed TLS and SSH use Authorized endpoint, not Local host or Isolated lab.

| Field | TLS example | SSH example |
|---|---|---|
| Name | Authorized TLS service | Authorized SSH service |
| Scope | Authorized endpoint | Authorized endpoint |
| Target IP | Actual approved IPv4 address | Actual approved IPv4 address |
| Protocol | TLS | SSH |
| Port | 443 (or actual service port) | 22 (or actual service port) |
| Server name | Actual TLS DNS name for SNI | Leave empty |
| SSH host key | Leave empty | Verified public host key |
| Authorization note | Approved assessment scope | Approved assessment scope |
| Enabled | Checked | Checked |

These are field examples, not permission to scan any external address.
Use the actual target approved by the owner and host operator. DNS names do
not replace the pinned IPv4 address. Private endpoints require additional
policy and application approval; protected networks remain prohibited.

### Obtain the SSH public host key

On the authorized target server, through an already trusted administrative
connection or console, obtain the public key actually configured for sshd.
For a server using the default Ed25519 host key:

```sh
cat /etc/ssh/ssh_host_ed25519_key.pub
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Confirm the fingerprint with the server owner via a trusted channel. Paste the
public key type and complete base64 key into SSH host key (for example the
format ssh-ed25519 followed by the key data). Do not paste a fingerprint alone,
a user login key, a private key, or an unverified ssh-keyscan result.
If the server uses another host key, obtain the actual supported public key.
On key rotation, verify the replacement independently and issue fresh approval.
See the [OpenSSH manual](https://man.openbsd.org/ssh-keygen).

## 2. Create an Authorization

Open Authorizations, select the enabled Asset, select TLS or SSH matching
its protocol, enter the approved change/ticket reference and a future
Valid until date/time, then save. The application records the target snapshot.
For changes to the target or policy, review and create a fresh authorization.
Lab assets require the matching lab mode instead.

The host operator must separately approve the exact IP and port using the
[operator commands](remote-scanner-setup.md#authorize-a-target).
An application authorization alone cannot grant network access.

## 3. Launch and review a scan

In Overview, under Launch authorized test, select Authorized TLS or Authorized
SSH and the matching authorization, then submit the test. Review the job
status and stored report. A failed or denied job may not produce a report.
Do not interpret a completed job as proof that every algorithm or trust
check passed; review the actual observations, errors and assessment.

TLS reports distinguish observed negotiation and certificate trust.
SSH reports distinguish offered algorithms, negotiated algorithms and host
identity verification. Hybrid key exchange is not proof of post-quantum
authentication or full system readiness.

## 4. Cryptographic Bill of Materials (CBOM)

Open Cryptographic Bill of Materials after a TLS or SSH report is stored.
The page shows the latest 50 TLS/SSH snapshots, including report ID, target,
identity trust status, algorithm, kind and observations. Lab-only reports
do not populate this page. Staff also need the scans.view_scan permission.

Use Native JSON for QuantumAgility inventory or CycloneDX 1.6 for
interoperability. Files are named qa-cbom-REPORTID-native.json and
qa-cbom-REPORTID-cyclonedx.json. Preserve the original scan evidence alongside
exports. The native source_sha256 (CycloneDX property
quantumagility:source-sha256) binds the canonical source report, not the
downloaded JSON file bytes. Validate CycloneDX against the matching 1.6 schema.
The dashboard exports are unsigned, observed-only inventories, not
certification or a complete inventory of software, keys or dependencies.
Treat reports as sensitive operational data.

## 5. Monitoring

Open Monitoring and select Manage plans. An authorized administrator can
configure a plan using a valid remote authorization, enable it and select
a supported interval. The operator must run the monitoring scheduler and
maintain both application and host approvals. Review Plans, Recent runs,
job status and local alerts. Expired or revoked permissions must be renewed
through the normal approval process, not bypassed.

## 6. Revoke access

Revoke the application authorization when the assessment ends. Ask the host
operator to revoke the corresponding host approval as well. Host approval
revocation removes the associated kernel access. For disabling the entire
scanner, follow the operator guide. See [Troubleshooting](troubleshooting.md)
for common errors.
