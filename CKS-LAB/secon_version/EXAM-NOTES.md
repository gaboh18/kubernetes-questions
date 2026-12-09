# Lab scope and grading

Read before starting the mock. The question sheet uses a host information box, a short context and a task specification for each exercise. These are original training questions, not reproduced exam questions or a promise of the exact current ExamUI wording. The [official CKS instructions](https://docs.linuxfoundation.org/tc-docs/certification/important-instructions-cks) describe designated SSH hosts, a host information box at the start of each task and returning to the base host between tasks. This lab adapts that workflow to a Mac terminal and Minikube.

The [candidate report](https://www.reddit.com/r/KubernetesCerts/comments/1rzoh2s/passed_cks_heres_what_actually_came_up/) inspired the topic sequence. The tasks, workloads and weights are local training choices. See [sources](EXAM-SOURCES.md) for technical corrections and broader preparation topics. Scenario revision 2, introduced on 5 November 2026, deliberately initializes the required local repairs as unfinished and verifies the starting state before the timer begins. Revision 5 uses a 20-second Falco capture scoped to an actual NGINX container ID. Revision 6 replaces Q3’s Deployment patch with a local Docker build and Trivy scan. Revision 7 uses standalone Pod triage for Q5. Revision 8 provisions Traefik and a TLS probe for Q8 before the timer.

## Environment and paths

The launcher in `secon_version` uses the parent `CKS-LAB` runtime and creates a two-node Docker/Calico cluster. Each `start` archives the previous attempt and replaces the verified owned lab. Use `time`, `score`, `ssh` and `kubectl` to continue an attempt.

| Location | Meaning |
| --- | --- |
| `cks-lab` | Control-plane SSH target: `./k8s-sim.sh ssh` |
| `cks-lab-m02` | Worker SSH target: `./k8s-sim.sh ssh --node cks-lab-m02` |
| `/opt/cks-lab/exam/` | Copied component files inside the control-plane node |
| `../.cks-state/jumpbox/exam/` | Exam files on your Mac, relative to `secon_version` |
| `../.cks-state/jumpbox/` | Shared certificate and key on your Mac, relative to `secon_version` |

The task and solution sheets use explicit Mac paths for local file operations. The launcher resolves file arguments passed to its kubectl wrapper from the parent `CKS-LAB` directory. For example, `vim ../.cks-state/jumpbox/tls.crt` from this folder and the wrapper's `--cert=.cks-state/jumpbox/tls.crt` argument refer to the same file. The solution guide labels Mac, SSH and external-lab commands separately.

Copied configuration is not activated. Never overwrite active Minikube API server, kubelet or etcd configuration with the supplied copies. External environments, controllers and tools named as prerequisites are not created automatically.

## Starting-state contract

A fresh attempt begins with the following faults. Startup reads back the uploaded copies and the actual workload objects; it stops before the timer if an assigned field is already repaired or the fixtures do not match.

| Tasks | Deliberate starting faults |
| --- | --- |
| 1 | Anonymous kubelet access enabled, webhook authentication disabled, AlwaysAllow authorization, etcd client certificates not required and an incorrect client CA path. All five changes are yours to make. |
| 3 | Starter Dockerfile uses the older base, copies an unused build cache, and runs as root. No scan reports are provided. |
| 5 | Four Ready standalone Pods. One is compliant and three violate the explicit root-filesystem or privilege requirements. |
| 6 | Incomplete audit coverage, Secret bodies recorded, incorrect policy/log paths and all three retention limits wrong; required mounts absent. |
| 9 | Existing Pod and ServiceAccount both enable automount; explicit projection has the wrong filename, audience, lifetime, mount path and read-only setting. Recreate the Pod with the correct complete specification. |
| 11 | Explicit root identity, non-root disabled, Unconfined seccomp, privileged execution, privilege escalation, no ALL capability drop and an added SYS_ADMIN capability. Restricted admission blocks the Pods. |
| 14, 15 | Istio sidecars and plaintext baseline are ready. The scoped STRICT policy, Role and RoleBinding are absent. |
| 8 | Traefik and the web Service are Ready. Candidate Ingress routes and the TLS Secret are absent. |
| 2, 7, 10 | Required Secret/policies/reports/findings are absent; both inventory containers remain present. Healthy applications, certificate inputs and test clients are prerequisites for these tasks. |

The setup records the successful local starting checks in the existing private `exam-expected.json` session metadata. It does not overwrite an in-progress attempt when you update the scripts. Use `start` when you are ready for a new attempt. Old attempts retain their original starting state.

Revision 10 provisions all 16 tasks before the timer, including Istio sidecars and the RBAC fixtures. The auxiliary cluster and daemon are separate from the main Minikube cluster. Component-copy tasks still grade saved configuration.

## What can be graded locally

Revision 11 removes the worker upgrade and renumbers the remaining tasks. Revision 12 adds kernel profile and CIS remediation tasks. Revision 13 adds live image admission and SHA-512 artifact verification. The timed section has 19 locally graded tasks worth 107 points. The report also shows a percentage. Older attempts retain their original rubric.

| Tasks | Local evidence | Additional verification |
| --- | --- | --- |
| 1, 6 | Parsed YAML, required settings, flags, mounts and preserved component prerequisites; automatic CONFIG checks | Apply appropriate real configuration on a separate disposable Linux control plane, verify syntax, component/API health and the intended behavior. |
| 2 | Original certificate, valid TLS Secret, preserved mount and healthy Deployment | Inspect events and mounted material as needed. |
| 3 | Root starter build (2), hardened non-root build (2), size reduction (1), and matching Trivy reports (1 each) | The grader rescans the local image tags with the cached database to verify both table reports. |
| 5 | One point for each noncompliant Pod removed and three for preserving the original compliant, Ready Pod. | The grader checks the survivor’s original UID and rejects substitute Pods. |
| 4 | Scoped live Falco process capture (4 points) and saved incident report (3 points) | The runner starts two real NGINX containers and populates `q4_target_ids` with the target’s Docker ID. Falco uses its container plugin to read that identity. |
| 7 | Actual Calico-backed traffic from allowed, denied and same-namespace clients | Keep backend and clients healthy. Failed command execution is not proof of denied traffic. Policies are additive. |
| 8 | Ingress and supplied TLS Secret (2), live HTTP redirect (2), and trusted HTTPS response (2) | A preinstalled Traefik controller and in-cluster client verify routing without host DNS or published ports. |
| 9 | Explicit projection, requested lifetime/audience, both automount settings, read-only mount and Ready Pod | Requested lifetime may differ from actual issued lifetime. The audience is an exercise value, not a statement about API server accepted audiences. |
| 10 | Both SPDX package reports, exact finding, removal of the correct container and healthy survivor | Setup uses native Trivy to record both package inventories. The grader accepts native SPDX JSON and tag/value reports. Package presence alone is not a vulnerability claim. |
| 11 | Restricted namespace label, compliant security settings and healthy Pods | Diagnose admission failures without weakening namespace enforcement. |
| 12 | Real socket permissions and access checks for both users; no guest process retaining the Docker group | The isolated daemon has no Mac Docker socket mount. |
| 13 | Policy scope, cross-node authentication map entry, denied peer and local-host response | Setup proves a SPIRE handshake before removing the setup policy. |
| 14 | Scoped STRICT Istio policy, sidecar access, plaintext rejection and sibling access | Uses actual Envoy sidecars in the auxiliary cluster. |
| 15 | Exact Role and RoleBinding, plus live allow and deny decisions | Kubernetes SubjectAccessReview evaluates the ServiceAccount identity. |
| 16 | Installed seccomp profile, live syscall denial, and AppArmor profile selection | AppArmor selection is a template check on Docker Desktop. |
| 17 | Before and after reports plus two passing live kube-bench checks | Original CIS controls inspect a staged copy on the node. |
| 18 | Namespaced image policy, live rejected and admitted requests | Server-side dry runs exercise the admission controller without creating probe workloads. |
| 19 | SHA-512 report, preserved valid artifact, and quarantined altered artifact | Artifact and manifest hashes are captured during setup. |

## Checking saved answers

`./k8s-sim.sh score` checks all supported tasks. `./k8s-sim.sh score --task 1` checks only question 1; substitute any task number listed in the prompt. Each command rereads the current files and objects without resetting the session or changing a component.

For component copies, `PASS CONFIG` means all task requirements and preserved component prerequisites passed static checks. `FAIL CONFIG` lists the requirements still unmet. Every requirement must pass before configuration points are awarded; there is no credit merely for inherited correct defaults. `ERROR` means the evidence could not be read or parsed, and receives no credit. Malformed YAML, duplicate keys, conflicting command flags, wrong CA paths, missing mounts and explicitly disabled required plugins do not pass.

The grader uses a bundled pinned PyYAML SafeLoader with duplicate-key rejection, so flow-style YAML and normal formatting variations are supported without installing anything on the Mac. Validation covers the specified settings and component prerequisites; it is not a full Kubernetes schema check, nor proof that an edited copy was activated. Test real authentication, log rotation and webhook behavior separately on disposable infrastructure. Attempts created before revision 3 keep the 72-point ceiling.

## Technical notes for review

- Kubelet webhook/authorization fields do not configure etcd; etcd uses certificate-based transport controls. Preserve peer TLS and authenticated client access.
- The image username `nobody` and task 3's requested numeric runtime UID are separate requirements; do not assume the name maps to that UID.
- A basic Metadata audit policy avoids capturing Secret bodies. For live verification, generate requests and inspect actual delivery and rotation; flags in a copy are rehearsal only.
- Ingress redirect settings depend on the installed controller. The retired community ingress-nginx controller is not installed automatically. See the source sheet for the retirement reference.
- For worker upgrades, inspect available package revisions and workload constraints before draining. Avoid unconditional force or data-deletion options.
- The staged image webhook's `.invalid` backend is intentionally unreachable. Use a reachable authenticated backend on a disposable control plane to test allowed, denied and unavailable-backend behavior.
- Cilium's local `host` and `remote-node` identities are distinct. Check other policies for additive bypasses; configure WireGuard/IPsec separately if an exercise requires traffic encryption.
- Keep recovery copies outside watched static-manifest directories when practicing live component changes on a disposable Linux cluster.

After the attempt, review [solutions](EXAM-SOLUTIONS.md), record failed evidence and revisit the original drill bank for AppArmor/seccomp, encryption, signatures, scanning and RBAC coverage beyond this particular report.
