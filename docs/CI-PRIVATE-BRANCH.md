# Running CI for a private branch (self-hosted runner)

The workflow (`.github/workflows/ci.yml`) runs on `push` to `main` and on
`workflow_dispatch` only. It has no `pull_request` trigger, uses no repository
secrets and requests `contents: read`.

## Preconditions

1. The repository is private:
   `gh api repos/<owner>/<repo> --jq .private` → `true`.
2. Actions settings: fork pull request workflows disabled; "Require approval for
   all outside collaborators" enabled; workflow permissions "Read repository
   contents".
3. The branch contains only reviewed commits (`git log main..<branch>`), no
   secrets (`git diff main..<branch> --stat` reviewed; `tools/check_runtime_image.sh`
   guards the image, not the repository).
4. The runner VM is idle. The QuantumAgility runner shares a Docker daemon with
   another project's runner: during the run, stop or pause the other runner
   service so that no foreign job can see or modify this run's containers and
   images, and so this run cannot affect the other project.
   * Idle means no `Runner.Worker` process on the VM (`ps -eo comm | grep -x Runner.Worker`
     prints nothing) and the other runner's latest worker log ends with
     "Job completed". Re-check immediately before stopping; never stop a runner
     with a running worker.
   * Stop the other runner's service with `systemctl stop` only (keep it
     enabled) and confirm no process of its user remains.
5. Record the daemon state before the run: images (with IDs), all containers,
   networks, volumes, `docker system df`.

## Procedure

```sh
git push origin hardening/v0.18.1                       # branch push does not trigger CI
gh workflow run ci.yml --ref hardening/v0.18.1          # uses the branch's workflow file
gh run list --workflow ci.yml --branch hardening/v0.18.1 --limit 1
gh run watch <run-id> --exit-status
```

`workflow_dispatch` must exist in the workflow on the default branch for the
dispatch to be accepted; it does (`main` already declares it).

## After the run

* Check the cleanup step removed `qa-ci:<run_id>`, `qa-runtime:<run_id>`,
  `qa-ci-ssh:<run_id>` and the temporary networks, and compare images,
  containers, networks and volumes with the recorded state. Expected
  differences: the digest-pinned `postgres` and `redis` base images (cache) and
  BuildKit cache growth. Any new anonymous volume
  (`com.docker.volume.anonymous` label, created during the run) is a leak:
  remove exactly those volumes by name.
* Resume the other project's runner.
* Never dispatch the workflow for refs you have not reviewed: a self-hosted
  runner with Docker access executes the ref's code with root-equivalent
  privileges on the runner VM.

## Before the repository becomes public

Separate runners per project (own VM or rootless Docker), and GitHub-hosted
runners for anything triggered by untrusted input.
