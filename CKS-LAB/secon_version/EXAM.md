# CKS practice exam

**Timed section:** 120 minutes · **Local tasks:** 16 · **Total weight:** 100%

These are original practice questions. The host information and task layout approximate the exam experience; question wording and weights are local training choices.

Start from `secon_version` with `./k8s-sim.sh start`. The timer begins after setup completes. Use `./k8s-sim.sh time` to check it.

For tasks assigned to `cks-lab`, connect from your Mac with `./k8s-sim.sh ssh` and use `kubectl` inside that session. Use `sudo` when required. Return to your Mac with `exit` between host tasks. Alternatively, run cluster commands from your Mac with `./k8s-sim.sh kubectl ...`.

Paths beginning with `/opt/cks-lab` are inside the node. Paths beginning with `../.cks-state` are on your Mac, relative to `secon_version`. Setup prepares Traefik, an auxiliary kubeadm cluster with Cilium and Istio, and an isolated Docker daemon before starting the timer. Edit only the specified component copies; leave active Minikube component files unchanged.

Each task includes a reference link for this practice lab. For the actual exam, follow the [Linux Foundation resource rules](https://docs.linuxfoundation.org/tc-docs/certification/certification-resources-allowed#certified-kubernetes-security-specialist-cks).

Review [lab scope and grading](EXAM-NOTES.md) before beginning. Open [solutions](EXAM-SOLUTIONS.md) after your attempt.

---

## Task 01 | Component authentication

**Weight:** 7%

> **Host:** `cks-lab` · **Scope:** configuration copies
> **Files:** `/opt/cks-lab/exam/kubelet-config.yaml`, `/opt/cks-lab/exam/etcd.yaml`
> **Reference:** [Kubelet configuration](https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/)

**Context**

A security review identified five authentication and authorization faults in the supplied node and etcd configurations.

**Task**

Update the supplied configuration files so that:

- The kubelet rejects anonymous requests, enables webhook authentication and uses webhook authorization.
- etcd requires a valid client certificate signed by its trusted CA for client connections. Restore the client CA path using the unchanged peer CA reference in the supplied manifest.
- Existing peer TLS settings, certificate paths and data paths are preserved.

Save the corrected copies at their original paths. Do not apply them to the running Minikube components.

---

## Task 02 | Restore a TLS workload

**Weight:** 5%

> **Host:** `cks-lab` · **Namespace:** `exam-tls`
> **Deployment:** `certificate-reader`
> **Input files on your Mac:** `../.cks-state/jumpbox/tls.crt`, `../.cks-state/jumpbox/tls.key`
> **Reference:** [TLS Secret](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_secret_tls/)

**Context**

The Deployment cannot start successfully because a required TLS Secret is missing.

**Task**

Create a TLS Secret named `site-tls` from the supplied certificate and private key in the Deployment's namespace.

Restore the Deployment to one available replica. Preserve its existing read-only Secret mount at `/tls` and use the supplied certificate material.

---

## Task 03 | Build and scan a hardened image

**Weight:** 7%

**Work from the `secon_version` directory in your Mac terminal.** Use `../.cks-state/jumpbox/exam/q3/` as the Docker build context. It contains the supplied `Dockerfile` and application files. Save both reports in that directory.

1. Before editing the Dockerfile, build the starter image as `cks-q3:before`. Scan it for `HIGH` and `CRITICAL` vulnerabilities and save the report as `before-scan.txt`.
2. Edit the supplied Dockerfile so it uses `alpine:3.24`, leaves `build-cache.bin` out of the image, and runs as `nobody`. Preserve the application files, existing image label, and startup command.
3. Build the updated image as `cks-q3:after`. Leave both image tags available locally. Verify that the updated image is smaller than the starter image. Scan it for the same severities and save the report as `after-scan.txt`.

**Scanner provided.** Run `./k8s-sim.sh image-scan before` or `./k8s-sim.sh image-scan after` for the corresponding image. Each command prints the filtered Trivy report to standard output. Redirect that output to the required report file.

---

## Task 04 | Capture process execution with Falco

**Weight:** 7%

> **Environment:** local Falco runner, started from your Mac
> **Target:** the NGINX container whose current Docker ID is in the supplied Falco list `q4_target_ids`
> **Files on your Mac:** `../.cks-state/jumpbox/exam/falco_rules.local.yaml`, `../.cks-state/jumpbox/exam/falco-incident.txt`
> **Reference:** [Falco rule fields](https://falco.org/docs/reference/rules/supported-fields/)

Complete the Falco rule to record process executions from the target NGINX container. Filter on `container.id` using `q4_target_ids`. The runner starts two NGINX containers from the same image, so the image name alone matches both.

Format each incident as `timestamp,uid,processName` using Falco output fields. Run `./k8s-sim.sh falco-capture` for the supplied 20-second observation and save its output to `falco-incident.txt`.

---

## Task 05 | Triage immutable Pods

**Weight:** 6%

> **Host:** `cks-lab` · **Namespace:** `exam-immutable`
> **Reference:** [Pod security context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)

Inspect the standalone Pods in this namespace. Delete each Pod with any container that is privileged or whose root filesystem is writable. Treat a missing `readOnlyRootFilesystem` setting as writable.

Leave the original compliant Pod running. Delete only the noncompliant Pods.

---

## Task 06 | Configure API auditing

**Weight:** 7%

> **Host:** `cks-lab` · **Scope:** configuration copies
> **Files:** `/opt/cks-lab/audit/audit-policy.yaml`, `/opt/cks-lab/exam/kube-apiserver.yaml`
> **Reference:** [Kubernetes auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)

**Context**

The supplied audit configuration has incomplete coverage, exposes Secret bodies and uses incorrect log settings. The cluster requires metadata for every API operation.

**Task**

Update the supplied audit policy to record request metadata for all API operations without recording request or response bodies.

Configure the copied API server manifest to use that policy and these log settings:

| Setting | Required value |
| --- | --- |
| Log path | `/var/log/k8s/audit.log` |
| Maximum backup files | `2` |
| Maximum age | `7` days |
| Maximum size per file | `10 MiB` |

Include the required policy and log mounts, with the policy mounted read-only. Preserve unrelated API server settings. Do not replace the active manifest.

---

## Task 07 | Restrict namespace ingress

**Weight:** 7%

> **Host:** `cks-lab` · **Namespace:** `exam-backend`
> **Target Pods:** `app=api`
> **Reference:** [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

**Context**

The backend currently accepts connections from namespaces that should not have access.

**Task**

Create a NetworkPolicy named `default-deny-ingress` that selects all Pods in `exam-backend` and denies ingress by default.

Add a policy allowing only Pods in namespace `exam-allowed` to reach Pods labeled `app=api` on TCP port `8080`.

Use ingress-only policies and leave egress unrestricted. Preserve the existing workloads and `probe` Pods. Connections from `exam-allowed` must succeed; connections from `exam-denied` and other Pods in `exam-backend` must be blocked.

---

## Task 08 | Expose an application over HTTPS

**Weight:** 6%

> **Host:** `cks-lab` · **Namespace:** `exam-ingress`
> **Backend:** Service `web:80` · **IngressClass:** `cks-traefik`
> **TLS files on your Mac:** `../.cks-state/jumpbox/exam/q8/tls.crt`, `tls.key` in the same directory
> **Reference:** [Traefik Ingress options](https://doc.traefik.io/traefik/reference/routing-configuration/kubernetes/ingress/)

Expose `exam.cks.local` using an Ingress with a Prefix route for `/` to `web:80`. Create a TLS Secret from the supplied certificate and key. Traefik and its `web` and `websecure` entrypoints are ready before the timer.

Configure an HTTP Ingress on `web` to redirect requests to HTTPS using the supplied Traefik middleware `redirect-https@file`. Serve the application on `websecure` using the TLS Secret. Run `./k8s-sim.sh score --task 8` to verify the redirect, certificate trust, hostname and backend response through the controller.

---

## Task 09 | Control ServiceAccount token mounts

**Weight:** 6%

> **Host:** `cks-lab` · **Namespace:** `exam-tokens`
> **ServiceAccount:** `app-sa` · **Existing Pod:** `token-client`
> **Reference:** [ServiceAccount token projection](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#serviceaccount-token-volume-projection)

**Context**

An existing application automatically mounts API credentials and has an incorrectly configured explicit token projection.

**Task**

Disable automatic ServiceAccount token mounting on `app-sa` and repair the existing Pod `token-client`, keeping it on that ServiceAccount. Recreate only this Pod if required to change immutable fields.

Configure the Pod with a projected ServiceAccount token having these properties:

| Setting | Required value |
| --- | --- |
| Mount directory | `/var/run/secrets/tokens` |
| Token filename | `token` |
| Audience | `cks-lab` |
| Requested lifetime | `3600` seconds |
| Mount access | Read-only |

Preserve the application image and long-running command and ensure the replacement Pod is Ready.

---

## Task 10 | Upgrade a worker node

**Weight:** 7%

> **Environment:** local kubeadm cluster. Use `./k8s-sim.sh ops-kubectl` to administer it and `./k8s-sim.sh ops-worker` for the worker shell.
> **Starting state:** control plane v1.35.8, worker v1.35.7, target Debian packages staged under `/opt/cks-upgrade/`
> **Reference:** [Upgrade Linux worker nodes](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/upgrading-linux-nodes/)

Drain the worker and upgrade its kubeadm, kubectl and kubelet packages to v1.35.8. Run the kubeadm worker configuration upgrade, restore the package holds and restart kubelet. Return the original worker to a Ready, schedulable state.

Restore the `exam-upgrade/workload` Deployment on that worker. Preserve its existing persistent volume claim and data.

---

## Task 11 | Identify an image through its SBOM

**Weight:** 7%

> **Host:** `cks-lab` · **Namespace:** `exam-supply`
> **Deployment:** `inventory` · **Containers:** `amber`, `cobalt`
> **Outputs on your Mac:** `../.cks-state/jumpbox/exam/amber.spdx`, `../.cks-state/jumpbox/exam/cobalt.spdx`, `../.cks-state/jumpbox/exam/findings.json`
> **Tool:** the local Trivy runner. Use `./k8s-sim.sh image-sbom IMAGE` from your Mac.
> **Reference:** [Trivy SBOM](https://trivy.dev/docs/latest/guide/supply-chain/sbom/)

**Context**

One of the Deployment's container images includes the package `libcrypto3` and must be removed from service.

**Task**

Generate an SPDX 2.x SBOM containing package data for each container image. Save each report under its corresponding container name at the paths above. JSON and tag/value SPDX formats are accepted.

Identify the container whose image contains `libcrypto3`. Write a JSON object with exactly these fields to `findings.json`: `container`, `image` and `package`.

Remove only the identified container from the Deployment. Preserve the remaining container and its image, and ensure the Deployment has one available replica.

---

## Task 12 | Repair a Pod Security violation

**Weight:** 6%

> **Host:** `cks-lab` · **Namespace:** `exam-restricted`
> **Deployment:** `locked-app`
> **Reference:** [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

**Context**

The namespace enforces the Restricted Pod Security Standard. The Deployment cannot create compliant Pods.

**Task**

Identify and correct the Deployment's security settings so that its Pods satisfy the namespace's enforced policy.

Restore one available replica. Preserve Restricted enforcement on the namespace and keep the application workload in place.

---

## Task 13 | Remove unauthorized Docker access

**Weight:** 5%

> **Host:** isolated local daemon. Enter it with `./k8s-sim.sh docker-host`.
> **Users:** unauthorized `q13guest`, authorized `q13operator`
> **Reference:** [Docker group access](https://docs.docker.com/engine/install/linux-postinstall/)

Remove the guest from the Docker group and restore socket ownership and mode to `root:docker` and `0660`. Preserve the operator’s access.

The guest has an existing session holding the old supplementary group. Its PID is supplied in `/tmp/cks-q13-guest.pid`. End that session and verify access through the isolated daemon.

---

## Task 14 | Require Cilium mutual authentication

**Weight:** 6%

> **Environment:** local Cilium/SPIRE cluster. Use `./k8s-sim.sh ops-kubectl`.
> **Draft policy on your Mac:** `../.cks-state/jumpbox/exam/q14-policy.yaml`
> **Reference:** [Cilium mutual authentication](https://docs.cilium.io/en/stable/network/servicemesh/mutual-authentication/mutual-authentication/)

For Pods labeled `app=invoices` in `exam-mesh`, require mutual authentication for TCP/8080 from `exam-allowed`. Leave a separate TCP/8080 exception for the local host without authentication. Other application namespaces must be blocked.

Complete the draft, apply it, and verify cross-node authentication, the denied client and local-host access with `./k8s-sim.sh score --task 14`.

---

## Task 15 | Require Istio mTLS for one workload

**Weight:** 6%

> **Environment:** local Istio sidecar lab. Use `./k8s-sim.sh ops-kubectl`.
> **Namespace:** `exam-istio` · **Target:** `app=mesh-web`
> **Reference:** [Istio PeerAuthentication](https://istio.io/latest/docs/reference/config/security/peer_authentication/)

Require mutual TLS for inbound traffic to `mesh-web` using a workload-scoped Istio `PeerAuthentication` policy. Keep the sidecar client working and block the plaintext client from `mesh-web`. The plaintext client must still reach `status-web` in the same namespace. Keep the existing workloads and Services.

---

## Task 16 | Grant least-privilege ConfigMap access

**Weight:** 5%

> **Host:** `cks-lab` · **Namespace:** `exam-rbac` · **ServiceAccount:** `storefront`
> **Reference:** [Kubernetes RBAC and resource names](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)

Create a namespaced Role and RoleBinding granting `storefront` permission to `get` only the `storefront-config` ConfigMap in `exam-rbac`. Keep access to other ConfigMaps, Secrets, Pods and write operations denied. The same-named ConfigMap in `exam-rbac-other` must remain inaccessible.
