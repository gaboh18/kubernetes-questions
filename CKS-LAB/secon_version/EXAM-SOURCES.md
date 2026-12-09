# Sources and fidelity decisions

Checked 7 December 2026.

The public [Pass4Success samples](https://www.pass4success.com/linux-foundation/cks/dumps) are unverified practice material. The [Linux Foundation CKS page](https://training.linuxfoundation.org/certification/certified-kubernetes-security-specialist/) is the scope reference. It lists a two-hour hands-on exam and Kubernetes v1.37. The local launcher defaults to v1.35.0. The official domain weights are Cluster Setup 15%, Cluster Hardening 15%, System Hardening 10%, and 20% each for Minimize Microservice Vulnerabilities, Supply Chain Security, and Monitoring, Logging and Runtime Security.

## Task-by-task fidelity review

| Task | Closest public example | Local workflow and current limit |
| --- | --- | --- |
| 01 Component authentication | No direct match | Rehearses kubelet and etcd settings under Cluster Setup. Saved copies check the configuration without testing a live component restart. |
| 02 TLS Secret | No. 15 is related Secret practice | Q2 restores an actual Pod mount using the supplied certificate and key. The public exercise covers encryption at rest, which Q2 does not exercise. |
| 03 Build and scan | Nos. 18 and 2 | Builds two local images, compares size and uses Trivy for HIGH/CRITICAL reports. The scanner exercise operates on local builds instead of removing image users from a namespace. |
| 04 Falco | No. 14 | A 20-second live, single-container-ID-filtered capture produces the requested three-field report. The lab starts an extra NGINX control container to test scope. |
| 05 Immutability | No. 10 | Inspect and remove only the noncompliant standalone Pods. The local task defines writable roots using the omitted-field default and checks original survivor identity. |
| 06 Auditing | No. 20 | The local policy records metadata and checks flags and mounts on a copy. Live log delivery and rotation require a disposable control plane. |
| 07 NetworkPolicy | Nos. 3 and 11 | Two ingress policies and real allow/deny probes. The task leaves egress unrestricted. |
| 08 HTTPS Ingress | No direct match | Official Cluster Setup skill. A preinstalled Traefik controller and trusted in-cluster probe verify TLS termination, redirect and backend response. |
| 09 ServiceAccount | No. 4 | The local exercise repairs automount and an explicit token projection. Q15 separately covers least-privilege RBAC. |
| 10 SBOM | No. 2 is adjacent image analysis | Trivy generates SPDX from both prepared images. The candidate selects by package inventory and verifies a live Deployment rollout. |
| 11 Restricted admission | No. 9 is an older approach | Uses current Pod Security Admission. The public PodSecurityPolicy resource was removed in Kubernetes v1.25. |
| 12 Docker access | No. 17 is adjacent host hardening | A network-isolated Linux Docker daemon provides real group, socket and existing-session checks. Dedicated AppArmor and custom seccomp application remain gaps. |
| 13 Cilium authentication | No direct match | A local SPIRE-enabled identity exercise. The official domain also calls for verifying Pod-to-Pod encryption. |
| 14 Istio mTLS | No direct match | Scope strict mutual TLS to one workload and verify mesh and plaintext traffic. |
| 15 Least-privilege RBAC | No direct match | Grant a ServiceAccount read access to one ConfigMap and verify authorization decisions. |
| 16 Kernel profiles | No direct match | Live Localhost seccomp syscall denial and an AppArmor profile-selection task. |
| 17 CIS remediation | No direct match | Original kube-bench checks inspect a copied API server manifest before and after remediation. |
| 18 Admission controller | No direct match | Native ValidatingAdmissionPolicy and binding enforce image-tag rules through live API admission. |
| 19 Artifact integrity | No direct match | Verify release archives against a trusted SHA-512 manifest and quarantine the altered artifact. |

The largest remaining gaps are live control-plane enforcement, host kernel profiles, artifact signing, registry policy and Cilium payload encryption. The Docker access exercise and Cilium authentication have local runtime checks. Worker upgrades are practiced separately.

| Report detail | Practice implementation or correction |
| --- | --- |
| Component authentication | Separate kubelet anonymous/webhook settings from etcd's certificate-based transport controls. [etcd transport security](https://etcd.io/docs/v3.6/op-guide/security/) |
| Missing TLS Secret | A real Deployment starts blocked on a missing Secret and must recover with its mount preserved. |
| Image build and scan | Q3 combines before/after Dockerfile builds and size comparison with a severity-filtered scan of each local image. [Public examples 2 and 18](https://www.pass4success.com/linux-foundation/cks/dumps) · [Trivy image CLI](https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_image/) |
| Runtime incident | A local Falco run observes live process execution in actual NGINX containers and checks the Docker container ID and saved incident report. |
| Namespace policy | Actual Calico-backed traffic checks include allowed namespace, denied namespace and same-namespace source. |
| Ingress redirect annotation | The local controller is Traefik. Attach the prepared RedirectScheme middleware to the HTTP Ingress. [Retirement announcement](https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/) |
| Worker patch procedure | Exact apt package revisions must come from the configured repository. Drain options depend on workloads. Use kubeadm's worker procedure and verify final health; a Minikube version or new worker is not an upgrade. [Linux worker upgrade](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/upgrading-linux-nodes/) |
| SBOM | Inspect both actual image reports and remove only the affected container from a Deployment. Presence of a package alone does not identify a specific CVE. [BOM project](https://github.com/kubernetes-sigs/bom) |
| Restricted namespace | Admission is already enforcing; fix the broken Deployment instead of earning points for a namespace label. [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) |
| Cilium authentication | A DNS-only policy is not equivalent. Mutual authentication requires feature configuration and SPIRE; it does not itself encrypt application traffic. [Architecture/prerequisites](https://docs.cilium.io/en/stable/network/servicemesh/mutual-authentication/mutual-authentication/), [configuration and verification](https://docs.cilium.io/en/stable/network/servicemesh/mutual-authentication/mutual-authentication-example/) |

Q12 changes only the socket of its isolated Docker daemon. Component-copy exercises are still identified as such. Revision 13 grades 107 points across 19 timed tasks. Weights are local training choices.
