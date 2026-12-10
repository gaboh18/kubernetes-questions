# CKS practice exam

**Timed section:** 120 minutes · **Local tasks:** 19 · **Total points:** 107

These are original practice questions. The host information and task layout approximate the exam experience; question wording and weights are local training choices.

Start from `secon_version` with `./k8s-sim.sh start`. The timer begins after setup completes. Use `./k8s-sim.sh time` to check it.

Run the access commands shown in each task from `CKS-LAB/secon_version` on your Mac. Inside an SSH session, use plain `kubectl` for cluster commands and `sudo` when needed. Run `exit` to return to your Mac before using Mac-local files or simulator commands.

Paths beginning with `/opt/cks-lab` are inside the node. Paths beginning with `../.cks-state` are on your Mac, relative to `secon_version`. Setup prepares Traefik, an auxiliary kubeadm cluster with Cilium and Istio, and an isolated Docker daemon before starting the timer. Edit only the specified component copies; leave active Minikube component files unchanged.

The documentation links under each task are for this practice lab. During the actual exam, follow the [Linux Foundation resource rules](https://docs.linuxfoundation.org/tc-docs/certification/certification-resources-allowed#certified-kubernetes-security-specialist-cks).

Worker upgrade practice is separate in KillerCoda.

Review [lab scope and grading](EXAM-NOTES.md) before beginning. Open [solutions](EXAM-SOLUTIONS.md) after your attempt.

---

## Task 01 | Component authentication

**Points:** 7

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter the `cks-lab` control-plane node.
>
> **Scope** · Configuration copies

**Official documentation** · [Kubelet configuration](https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/) · [etcd transport security](https://etcd.io/docs/v3.6/op-guide/security/)

Correct the authentication and authorization settings in these files.

- `/opt/cks-lab/exam/kubelet-config.yaml` · Reject anonymous requests and use webhooks for authentication and authorization.
- `/opt/cks-lab/exam/etcd.yaml` · Require client certificates signed by the cluster's trusted CA. Use the same CA as the existing peer configuration.

Save the copies in place. Preserve the peer TLS settings, server certificate and key paths, and data paths. Leave the running components untouched.

---

## Task 02 | Restore a TLS workload

**Points:** 5

> **Access** · Work from your Mac. Use `./k8s-sim.sh kubectl ...` for cluster operations on `cks-lab`. Use the Mac terminal for local files and tools.
>
> **Scope** · Namespace `exam-tls`

**Official documentation** · [Kubernetes TLS Secrets](https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets)

The `certificate-reader` Deployment is missing its TLS Secret. Create a TLS Secret named `site-tls` from the supplied `tls.crt` and `tls.key`. Both files are under `../.cks-state/jumpbox/` on your Mac.

Restore the Deployment to one available replica with its existing read-only mount at `/tls`.

---

## Task 03 | Build and scan a hardened image

**Points:** 7

> **Access** · Work from your Mac terminal in `CKS-LAB/secon_version`.

**Official documentation** · [Dockerfile reference](https://docs.docker.com/reference/dockerfile/) · [Trivy image commands](https://trivy.dev/docs/latest/references/configuration/cli/trivy_image/)

Use `../.cks-state/jumpbox/exam/q3/` as the Docker build context. It contains the supplied `Dockerfile` and application files. Save both reports in that directory.

1. Before editing the Dockerfile, build the starter image as `cks-q3:before`. Scan it for `HIGH` and `CRITICAL` vulnerabilities and save the report as `before-scan.txt`.
2. Edit the supplied Dockerfile so it uses `alpine:3.24`, leaves `build-cache.bin` out of the image, and runs as `nobody`. Preserve the application files, existing image label, and startup command.
3. Build the updated image as `cks-q3:after`. Leave both image tags available locally. Verify that the updated image is smaller than the starter image. Scan it for the same severities and save the report as `after-scan.txt`.

Use the native `trivy image` command with table output and the preloaded database. Scan the local Docker images with the database update disabled.

---

## Task 04 | Capture process execution with Falco

**Points:** 7

> **Access** · Work from your Mac terminal in `CKS-LAB/secon_version`.

**Official documentation** · [Falco rule conditions](https://falco.org/docs/concepts/rules/conditions/) · [Falco condition and output fields](https://falco.org/docs/reference/rules/supported-fields/)

Complete the supplied rule in `../.cks-state/jumpbox/exam/falco_rules.local.yaml` to capture process executions in the target NGINX container only. The supplied `q4_target_ids` list identifies that container. A second container runs the same image.

Write one comma-separated line per event with the event timestamp, numeric user ID, and process name, in that order. Save the 20-second capture to `../.cks-state/jumpbox/exam/falco-incident.txt`.

**Capture tool** · `./k8s-sim.sh falco-capture` runs the observation and prints the captured events.

---

## Task 05 | Triage immutable Pods

**Points:** 6

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter the `cks-lab` control-plane node.
>
> **Scope** · Namespace `exam-immutable`

**Official documentation** · [Kubernetes security contexts](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)

Inspect the standalone Pods and delete each Pod that has a privileged container or a container with a writable root filesystem. A root filesystem is writable if read-only mode has not been explicitly enabled.

Leave the original compliant Pod running.

---

## Task 06 | Configure API auditing

**Points:** 7

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter the `cks-lab` control-plane node.
>
> **Scope** · Configuration copies

**Official documentation** · [Kubernetes auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)

Update `/opt/cks-lab/audit/audit-policy.yaml` so it records metadata for every API request. Exclude request and response bodies.

Configure `/opt/cks-lab/exam/kube-apiserver.yaml` to use that policy and write audit logs to `/var/log/k8s/audit.log`. Retain at most 2 backup files for up to 7 days, with a maximum size of 10 MiB per file.

Mount the policy read-only in the API server container. Mount the host directory `/var/log/k8s` at the same path in the container with write access so the API server can create and rotate its audit logs. Preserve unrelated settings and leave the running API server untouched.

---

## Task 07 | Restrict namespace ingress

**Points:** 7

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter the `cks-lab` control-plane node.
>
> **Scope** · Namespace `exam-backend`

**Official documentation** · [Kubernetes NetworkPolicies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

Create an ingress-only NetworkPolicy named `default-deny-ingress` that denies ingress by default for all Pods in `exam-backend`. Add a separate ingress-only policy permitting Pods in `exam-allowed` to reach Pods labeled `app=api` on TCP port `8080`.

Connections from `exam-denied` and from other Pods in `exam-backend` must be blocked. Leave egress unrestricted and preserve the existing workloads and probe Pods.

---

## Task 08 | Expose an application over HTTPS

**Points:** 6

> **Access** · Work from your Mac. Use `./k8s-sim.sh kubectl ...` for cluster operations on `cks-lab`. Use the Mac terminal for local files and tools.
>
> **Scope** · Namespace `exam-ingress`

**Official documentation** · [Traefik Ingress options](https://doc.traefik.io/traefik/reference/routing-configuration/kubernetes/ingress/) · [Kubernetes Ingress TLS](https://kubernetes.io/docs/concepts/services-networking/ingress/#tls)

Expose `exam.cks.local` using IngressClass `cks-traefik`. Serve HTTPS on `websecure` with a Prefix route for `/` to Service `web` on port `80`. Use a Kubernetes TLS Secret created from the supplied `tls.crt` and `tls.key` under `../.cks-state/jumpbox/exam/q8/` on your Mac.

Requests on the `web` entrypoint must redirect to HTTPS using the supplied middleware `redirect-https@file`. The HTTPS endpoint must present the supplied certificate and return the application's response.

---

## Task 09 | Control ServiceAccount token mounts

**Points:** 6

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter the `cks-lab` control-plane node.
>
> **Scope** · Namespace `exam-tokens`

**Official documentation** · [Kubernetes ServiceAccount token projection](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#serviceaccount-token-volume-projection)

Explicitly disable automatic token mounting on both Pod `token-client` and ServiceAccount `app-sa`. Repair Pod `token-client` so it uses `app-sa` and mounts a projected ServiceAccount token at `/var/run/secrets/tokens/token`. The mount must be read-only, with audience `cks-lab` and a requested lifetime of `3600` seconds.

Leave `token-client` Ready with its original image and command. You may recreate this Pod.

---

## Task 10 | Identify an image through its SBOM

**Points:** 7

> **Access** · Work from your Mac. Use `./k8s-sim.sh kubectl ...` for cluster operations on `cks-lab`. Use the Mac terminal for local files and tools.
>
> **Scope** · Namespace `exam-supply`

**Official documentation** · [Trivy SBOM generation](https://trivy.dev/docs/latest/guide/supply-chain/sbom/)

Deployment `inventory` has two containers, `amber` and `cobalt`. One of their images contains `libcrypto3`.

1. Generate a package-level SPDX 2.x SBOM from each container's image. Save the reports as `amber.spdx` and `cobalt.spdx`. JSON and tag/value SPDX are accepted.
2. Save a JSON object in `findings.json` with exactly three fields, `container`, `image`, and `package`, identifying the affected container, its image reference, and the package.
3. Remove the affected container from the Deployment. Keep the other container and its existing image. Leave one available replica.

Save all three files under `../.cks-state/jumpbox/exam/` on your Mac. Use `trivy image` directly against the local Docker images.

---

## Task 11 | Repair a Pod Security violation

**Points:** 6

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter the `cks-lab` control-plane node.
>
> **Scope** · Namespace `exam-restricted`

**Official documentation** · [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted)

Deployment `locked-app` cannot create Pods under the namespace's Restricted Pod Security policy. Correct the Deployment's Pod template and restore one available replica.

Keep Restricted enforcement enabled and preserve the application workload.

---

## Task 12 | Remove unauthorized Docker access

**Points:** 5

> **Access** · From your Mac, run `./k8s-sim.sh docker-host` to enter the isolated Docker host.

**Official documentation** · [Docker Engine access on Linux](https://docs.docker.com/engine/install/linux-postinstall/)

The isolated Docker host has two local Linux user accounts. The guest account is `q13guest`, and the authorized operator account is `q13operator`. Both currently belong to the Linux group named `docker`.

1. Remove the user `q13guest` from the `docker` group. Keep `q13operator` in the group and preserve the operator's access to Docker.
2. Set the Docker daemon socket `/var/run/docker.sock` to owner `root`, group `docker`, and mode `0660`.
3. End the existing session for `q13guest`. Its process ID is recorded in `/tmp/cks-q13-guest.pid`. After the changes, `q13guest` must be unable to access Docker.

---

## Task 13 | Require Cilium mutual authentication

**Points:** 6

> **Access** · Work from your Mac. Use `./k8s-sim.sh ops-kubectl ...` for the auxiliary Cilium cluster.
>
> **Scope** · Namespace `exam-mesh`

**Official documentation** · [Cilium mutual authentication](https://docs.cilium.io/en/stable/network/servicemesh/mutual-authentication/mutual-authentication/)

Complete and apply the draft at `../.cks-state/jumpbox/exam/q13-policy.yaml` on your Mac. For Pods labeled `app=invoices`, enforce the following inbound access on TCP port `8080`.

- Traffic from Pods in `exam-allowed` requires mutual authentication, including across nodes.
- Traffic from the local host is allowed without mutual authentication.
- Traffic from other application namespaces is denied.

---

## Task 14 | Require Istio mTLS for one workload

**Points:** 6

> **Access** · Work from your Mac. Use `./k8s-sim.sh ops-kubectl ...` for the auxiliary Istio cluster.
>
> **Scope** · Namespace `exam-istio`

**Official documentation** · [Istio PeerAuthentication](https://istio.io/latest/docs/reference/config/security/peer_authentication/)

Apply a workload-level Istio PeerAuthentication policy that requires mutual TLS for inbound traffic to Pods labeled `app=mesh-web`. The client with an Istio sidecar must still reach `mesh-web`. The plaintext client must be blocked from `mesh-web` and must still reach `status-web` in the same namespace.

Preserve the existing workloads and Services.

---

## Task 15 | Grant least-privilege ConfigMap access

**Points:** 5

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter the `cks-lab` control-plane node.
>
> **Scope** · Namespace `exam-rbac`

**Official documentation** · [Kubernetes RBAC and resource names](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)

Grant ServiceAccount `storefront` permission to get only ConfigMap `storefront-config` in `exam-rbac`. In `exam-rbac`, create a Role named `storefront-reader` and a RoleBinding named `storefront-reader` that binds the Role to the `storefront` ServiceAccount.

The account must have no list, watch, or write access to ConfigMaps. Other ConfigMaps, including `storefront-config` in `exam-rbac-other`, must remain inaccessible. Keep access to Secrets and Pods denied.

---

## Task 16 | Apply kernel security profiles

**Points:** 4

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter `cks-lab`.
>
> **Scope** · Namespace `exam-kernel`. The two Deployment templates target the control-plane node.

**Official documentation** · [Kubernetes seccomp tutorial](https://kubernetes.io/docs/tutorials/security/seccomp/) · [Kubernetes AppArmor tutorial](https://kubernetes.io/docs/tutorials/security/apparmor/)

Copy the supplied seccomp profile `/opt/cks-lab/kernel/cks-deny-uname.json` into the node's kubelet seccomp directory and set its permissions to `0644`. Apply it to Deployment `syscall-probe` using the native security context. Keep the existing container and command. Leave one available replica whose logs report `blocked`.

Configure Deployment `file-writer` to use the supplied AppArmor profile `cks-deny-write` via the native security context. Keep it scaled to zero. This lab grades the AppArmor template because the local Docker Desktop kernel does not expose AppArmor enforcement.

---

## Task 17 | Remediate kube-bench CIS findings

**Points:** 3

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter `cks-lab`. Work as root in `/opt/cks-lab/cis`.

**Official documentation** · [kube-bench commands and flags](https://github.com/aquasecurity/kube-bench/blob/main/docs/flags-and-commands.md) · [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)

Run the installed `kube-bench` against the supplied CIS 1.10 configuration. Select the `master` target and controls `1.1.1` and `1.1.2`. Save the text output as `before.txt` in the working directory.

Use the findings to fix the owner and permissions of the supplied `kube-apiserver.yaml` copy in that directory. Run the same checks again and save the output as `after.txt`. Both checks must pass. Leave the live API server manifest untouched.

---

## Task 18 | Configure live image admission

**Points:** 4

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter `cks-lab`.
>
> **Scope** · Namespace `exam-admission`.

**Official documentation** · [Kubernetes admission controllers](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#validatingadmissionpolicy) · [ValidatingAdmissionPolicy and binding](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)

Create a fail-closed ValidatingAdmissionPolicy named `exam-image-tags` and a binding named `exam-image-tags-binding`. Enforce the policy in Deny mode only in `exam-admission`.

On Deployment creation and updates, reject requests if any regular container uses an untagged image or the `:latest` tag. Admit Deployments using explicit version tags or image digests. Leave requests in other namespaces unaffected. Keep the existing Deployment available for update checks.

---

## Task 19 | Verify SHA-512 artifact integrity

**Points:** 3

> **Access** · From your Mac, run `./k8s-sim.sh ssh` to enter `cks-lab`. Work as root in `/opt/cks-lab/artifacts`.

**Official documentation** · [GNU SHA-2 checksum utilities](https://gnu.org/software/coreutils/manual/coreutils.pdf#page=58)

Two release archives and a trusted `SHA512SUMS` manifest are in the working directory. Check both archives against the manifest and save the text results in `verification.txt` before moving either file.

Move the archive whose checksum fails into a `quarantine/` subdirectory. Leave the passing archive and the trusted checksum manifest in place.
