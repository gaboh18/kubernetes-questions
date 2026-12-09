# Second CKS mock exam

The timed section has 16 locally graded tasks worth 100 points.

- [EXAM.md](EXAM.md): 16 exam-style questions with host information, context and task requirements.
- [EXAM-NOTES.md](EXAM-NOTES.md): lab prerequisites, file locations, scoring limits and verification notes.
- [EXAM-SOLUTIONS.md](EXAM-SOLUTIONS.md): one step-by-step solution per task, with commands, Vim edits and expected results.
- [EXAM-SOURCES.md](EXAM-SOURCES.md): sources and corrections.
- `exam_mode.py`: scenario setup and scoring.
- `examples/`: supporting policy example.
- `tests/`: mock-specific regression tests.

## Update between Macs

Use the repository's normal commit/push/pull workflow. Include changes in the parent `CKS-LAB` runtime as well as this folder; both are required. Run `git pull --ff-only` on the other Mac after pushing the committed changes. No separate installer is needed. See [the shared update instructions](../README.md#update-between-macs-using-git).

Git leaves each Mac's ignored `.cks-state` directory intact. Run `./k8s-sim.sh score --task 1` to check an existing answer after pulling a grader update. Do not run `start` merely to load an update: it archives the current attempt and creates a new one.

## Start the mock

1. Open **Docker Desktop** and wait for its engine to be running. The simulator creates and configures its own two-node Minikube cluster; you do not need to start a Minikube container manually. Install Minikube, kubectl, Python 3, OpenSSL, Helm, and Trivy (`brew install trivy`). Setup fetches the pinned kind binary and images when needed.
2. Open a terminal and run:

```bash
cd /Users/gabo/Documents/Proyectos/kubernetes-questions/CKS-LAB/secon_version
./k8s-sim.sh start
```

3. Each `start` automatically saves the previous attempt under `../.cks-state/archives/`, removes the previous owned lab cluster and creates a fresh exam. Local answers, timing information, Kubernetes resource snapshots and available node files are backed up first. Use `time`, `score` or `kubectl` to continue working on your current attempt.
4. Wait for **“Session started: 120 minutes”**. Setup may download images on the first run. The two-hour countdown starts only after setup succeeds.
5. Display the questions:

```bash
./k8s-sim.sh tasks
```

Read [EXAM.md](EXAM.md) during your attempt and open [EXAM-SOLUTIONS.md](EXAM-SOLUTIONS.md) afterwards. The launcher also accepts the former `start --exam` spelling.

## Work on the tasks

All 16 tasks use the local timer. Q10, Q14 and Q15 share an auxiliary kind cluster with kubeadm, Cilium/SPIRE, and Istio sidecars. Q16 uses live authorization checks in Minikube. Q13 uses a separate Docker-in-Docker daemon. Setup downloads checksum-pinned kind on macOS and requires Docker Desktop, Helm, and registry/package access before starting the timer. Q10 uses plain kubectl with a separate kubeconfig and direct SSH to the worker. Startup verifies the SSH login before the timer. The SSH configuration is generated for fresh attempts. Q10 drains the node that hosts the Q14 application, so complete the uncordon and rollout before scoring Q14 if you start the upgrade first.

Use the simulator wrapper for Kubernetes commands so they target the lab regardless of your current context:

```bash
./k8s-sim.sh kubectl get pods -A
```

For an interactive control-plane session:

```bash
./k8s-sim.sh ssh
```

For an interactive worker session:

```bash
./k8s-sim.sh ssh --node cks-lab-m02
```

Inside either SSH node, use `kubectl` directly:

```bash
kubectl get nodes
kubectl get pods -A
kubectl get pods -n exam-immutable
```

Setup exposes the bundled, cluster-matching client and a private kubeconfig on both nodes, for the SSH user and `sudo -i`. It uses the lab API address reachable between nodes and keeps TLS verification enabled. Existing shell sessions can run `source /etc/profile.d/cks-lab-kubectl.sh` or reconnect to pick up the connection setting.

Run `exit` inside the node session to return to your Mac terminal before using the simulator commands again. Enter one node session at a time.

## Plain kubectl on your Mac

After successful setup, startup selects `cks-lab` if your previous context was empty or already `cks-lab`. This restores the selection after a fresh attempt recreates the cluster. An unrelated selected cluster is preserved; the simulator wrapper always targets the lab.

To select the existing lab for plain Mac commands without restarting:

```bash
kubectl config use-context cks-lab
kubectl get nodes
```

If plain kubectl tries `http://localhost:8080`, it is not using the lab endpoint. Select the lab as above or use `./k8s-sim.sh kubectl get nodes`. This context selection does not reset the exam or timer.

## Use Vim

The simulator uses **Vim** as its preferred editor. `kubectl edit` through the wrapper opens Vim on your Mac when it is installed:

```bash
./k8s-sim.sh kubectl get pods -n exam-immutable
```

Inside either node, edit files directly with Vim:

```bash
sudo vim /opt/cks-lab/exam/kube-apiserver.yaml
```

Setup attempts to install Vim on both owned exam nodes before the timer begins. When Vim is available, setup sets `EDITOR`, `VISUAL` and `KUBE_EDITOR` to `vim` for new SSH sessions. If installation fails, use an editor already available on the node.

For plain `kubectl edit` outside the wrapper, set these in your current terminal:

```bash
export EDITOR=vim VISUAL=vim KUBE_EDITOR=vim
```

## Timer and scoring

Q8 starts with Traefik, a ready web Service, and a certificate/key signed by a local CA. `score --task 8` probes redirect and trusted HTTPS from within the cluster.

Q3 uses real local Docker builds and Trivy HIGH/CRITICAL scans. Setup prepares both base images and the vulnerability database before the timer. Run `trivy image` directly against each Q3 Docker tag using the preloaded database. Q11 also uses native `trivy image` to generate SPDX reports from the two prepared Docker images. See the [Q3 walkthrough](EXAM-SOLUTIONS.md#task-03--build-and-scan-a-hardened-image).

New attempts prepare the pinned Falco and NGINX images and check the modern eBPF engine and container identity before the timer starts. Q4's `./k8s-sim.sh falco-capture` observes harmless process executions for 20 seconds in two disposable NGINX containers. It supplies the target Docker ID to the rule and writes the incident lines to standard output. Existing attempts retain the previous Q4 scoring and input files.

Check the remaining time:

```bash
./k8s-sim.sh time
```

Grade your work:

```bash
./k8s-sim.sh score
```

Check one answer at a time, for example question 1:

```bash
./k8s-sim.sh score --task 1
```

Scoring rereads the saved node files each time. Tasks 1 and 6 show `PASS CONFIG`/`FAIL CONFIG` with individual PASS/FAIL requirements; invalid YAML, duplicate keys/flags and unreadable evidence show `ERROR`. All required checks must pass to earn that task's points. These checks do not activate copied configuration or test live component enforcement. A YAML parser is bundled, so no package installation is needed. Updating the grader preserves your current answers and timer; no new exam is required.

The timer displays `EXPIRED` when time runs out. Expiry is advisory: your work remains available and you can still score it.

## Finish and clean up

When you want to remove the lab cluster, run:

```bash
./k8s-sim.sh cleanup
```

Manual cleanup is optional. For another attempt, simply run `./k8s-sim.sh start` again: it archives the old attempt and performs cleanup automatically. Manual `cleanup` removes the owned `cks-lab` profile and auxiliary hosts. It retains your local answer files.

Backups are kept in the parent `.cks-state/archives/<timestamp>_<unique-id>/` directory. Each contains the previous `jumpbox/` and session metadata. When a previous cluster is available, `cluster-resources.json` saves its workload/configuration objects and `node-files.tar.gz` saves its `/opt/cks-lab` files. When available, the archive includes auxiliary cluster objects and evidence scores. Archives are private to your user because they include lab Secrets and certificate keys. The new archive path is printed during startup. Archives are never removed automatically.

Startup stops before deleting the old cluster if it cannot verify ownership or create the backup. If local answers change after the snapshot, it retains those files and stops before starting the new exam. If the API is unavailable, restore lab access first. If deletion fails, the current local answers and timer remain in place and the backup is retained.

## Shared runtime and file locations

The mock shares the parent simulator's guarded runtime, `cks-lab` profile and `.cks-state` directory. Run one mock at a time. The original simulator remains in the parent directory; its `./k8s-sim.sh start --exam` command still works. This folder must stay inside `CKS-LAB` so the shared scripts remain available.

Run the task and solution commands from `secon_version`. **For Mac commands such as `vim`, use `../.cks-state/jumpbox/exam/`; shared certificates are in `../.cks-state/jumpbox/`.** The launcher resolves file arguments passed to its kubectl wrapper from the parent `CKS-LAB` directory, so wrapper arguments such as `--cert=.cks-state/jumpbox/tls.crt` omit `../`. Commands in the solution guide use the appropriate path for each case. Node paths such as `/opt/cks-lab/exam` are inside the node and stay the same.

The timed section has 16 locally graded tasks worth 100 points.

Run the mock-specific offline tests from this folder:

```bash
python3 -B -m unittest discover -s tests -v
```

## Backup troubleshooting

Run `./k8s-sim.sh doctor` from this folder to check Docker, Minikube, the lab kubeconfig and API, node readiness, Calico, CoreDNS, and whether each expected node can resolve `deb.debian.org`. It returns a nonzero exit status if a check fails and leaves the attempt and selected context in place. CoreDNS is checked through its rollout, service and endpoint slices. The Debian lookup runs on the nodes.

A Vim installation warning can indicate a node DNS or apt problem. Startup continues with the remaining setup and starts the timer after the API and both exam nodes pass readiness checks.

If a backup fails, startup keeps the existing lab. The error gives the archive directory; inspect `node-backup.log` there for SSH diagnostics. After correcting the problem, run `./k8s-sim.sh start` again. The backup transfer handles Minikube's terminal-based SSH connection automatically.

## Missing local session record

If a simulator node still exists after the local ownership file is lost, `start` can recover automatically. It verifies the node's `cks-lab-fixtures-v1` marker, independently reads the cluster identity using the node's admin kubeconfig and matches it against the host connection. It then restores `../.cks-state/cluster-uid`, archives the previous attempt and starts a fresh exam normally.

Recovery does not invent a timer or resume lost session metadata. Profiles without the simulator marker, unreachable APIs and identity mismatches are retained. Pull the complete repository update on the affected Mac before retrying `./k8s-sim.sh start`.
