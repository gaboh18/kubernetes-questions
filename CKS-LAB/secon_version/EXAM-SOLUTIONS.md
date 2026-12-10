# CKS mock exam: step-by-step solutions

Use this guide after attempting [the questions](EXAM.md). Each task below has its own procedure and a final check. Commands change your current attempt; run only the task you intend to solve.

## Before following the solutions

Start in the **`CKS-LAB/secon_version` folder on your Mac**, with an existing, successfully started exam. Do not run `start` again to open this guide: that creates a new attempt.

In your Mac terminal, define this shortcut once:

```bash
k() { ./k8s-sim.sh kubectl "$@"; }
k get nodes
```

`k` means the simulator's guarded kubectl wrapper. It targets `cks-lab` even when your current kubectl context points elsewhere. Define it again if you open a new Mac terminal. If `get nodes` fails, fix cluster access before following the workload solutions.

| Label in this guide | Where to run the commands |
| --- | --- |
| **Mac** | Your terminal in `CKS-LAB/secon_version`; `k` is available here. |
| **Inside cks-lab** | After running `./k8s-sim.sh ssh` from your Mac. Use plain `kubectl` here. |
| **Auxiliary lab** | The locally provisioned kubeadm/Cilium cluster and isolated Docker host. Use the wrapper named in each task. |

Mac answer files live in `../.cks-state/jumpbox/exam/`. Node configuration copies live in `/opt/cks-lab/exam/`. When a wrapper command takes a file argument, it resolves from the parent `CKS-LAB` folder; this is why the TLS command below uses `.cks-state/...` while `vim` uses `../.cks-state/...`.

For Vim: press `i` to edit, `Esc` to leave insert mode, then type `:wq` and press Enter to save and close. Type `:q!` to close without saving. Search with `/text` followed by Enter; press `n` for the next match.

Tasks 1 and 6 edit **copies only**. Never copy these files into `/etc/kubernetes/manifests` or overwrite the active kubelet configuration. Task 6 uses a staged copy of the API server manifest.

## Find a solution

| Task | Solution | Run from |
| --- | --- | --- |
| 01 | [Component authentication](#task-01--component-authentication) | SSH node |
| 02 | [TLS Secret](#task-02--restore-a-tls-workload) | Mac |
| 03 | [Image build and scan](#task-03--build-and-scan-a-hardened-image) | Mac |
| 04 | [Falco process capture](#task-04--capture-process-execution-with-falco) | Mac |
| 05 | [Immutability triage](#task-05--triage-immutable-pods) | cks-lab |
| 06 | [Audit configuration](#task-06--configure-api-auditing) | SSH node |
| 07 | [NetworkPolicy](#task-07--restrict-namespace-ingress) | Mac |
| 08 | [HTTPS Ingress](#task-08--expose-an-application-over-https) | Mac |
| 09 | [Projected token](#task-09--control-serviceaccount-token-mounts) | Mac |
| 10 | [SBOM investigation](#task-10--identify-an-image-through-its-sbom) | Mac; native Trivy |
| 11 | [Restricted Deployment](#task-11--repair-a-pod-security-violation) | Mac |
| 12 | [Docker access](#task-12--remove-unauthorized-docker-access) | Isolated local Docker host |
| 13 | [Cilium authentication](#task-13--require-cilium-mutual-authentication) | Local Cilium/SPIRE cluster |
| 14 | [Istio workload mTLS](#task-14--require-istio-mtls-for-one-workload) | Local Istio cluster |
| 15 | [Least-privilege RBAC](#task-15--grant-least-privilege-configmap-access) | Mac |
| 16 | [Kernel security profiles](#task-16--apply-kernel-security-profiles) | SSH node |
| 17 | [CIS remediation](#task-17--remediate-kube-bench-cis-findings) | SSH node |
| 18 | [Live image admission](#task-18--configure-live-image-admission) | SSH node |
| 19 | [SHA-512 artifact verification](#task-19--verify-sha-512-artifact-integrity) | SSH node |

---

## Task 01 | Component authentication

**Where:** inside `cks-lab`. **Result:** corrected kubelet and etcd configuration copies. This task receives automatic CONFIG checks; run `./k8s-sim.sh score --task 1` from your Mac after saving.

### 1. Open the kubelet copy

**Mac:**

```bash
./k8s-sim.sh ssh
```

**Inside cks-lab:**

```bash
vim /opt/cks-lab/exam/kubelet-config.yaml
```

Find the existing `authentication` and `authorization` sections. Change their fields to match the following, preserving any other fields, such as the existing client CA path. Do not add duplicate top-level sections.

```yaml
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
authorization:
  mode: Webhook
```

`anonymous.enabled: false` turns off unauthenticated access. The webhook settings delegate authentication and authorization decisions to Kubernetes.

### 2. Open the etcd copy

```bash
vim /opt/cks-lab/exam/etcd.yaml
```

Under `spec.containers`, locate the etcd container's existing `command` list. Ensure it contains:

```yaml
- --client-cert-auth=true
```

The client CA argument is deliberately incorrect. Change `--trusted-ca-file` to the same CA path shown by the unchanged `--peer-trusted-ca-file` argument. Preserve the existing server certificate/key arguments, peer TLS and data paths. Inspect the arguments first:

```bash
grep -E -- 'client-cert-auth|trusted-ca-file|cert-file|key-file|peer-|data-dir' /opt/cks-lab/exam/etcd.yaml
```

Change the existing `--client-cert-auth=false` entry to `true` and replace the incorrect client CA path; do not add conflicting duplicate flags. Both etcd faults must be repaired. All three kubelet fields above also start wrong in a fresh attempt.

### 3. Check and return to your Mac

```bash
grep -A 12 '^authentication:' /opt/cks-lab/exam/kubelet-config.yaml
grep -A 3 '^authorization:' /opt/cks-lab/exam/kubelet-config.yaml
kubectl get nodes
exit
```

**Done when:** the saved copy has anonymous authentication disabled, webhook authentication enabled and Webhook authorization; etcd's copy requires client certificates with the existing trusted CA. The live nodes should remain Ready because you edited copies. Testing new component behavior requires a separate disposable Linux cluster. [etcd client TLS reference](https://etcd.io/docs/v3.6/op-guide/security/).

---

## Task 02 | Restore a TLS workload

**Where:** Mac. **Result:** the missing Secret exists and `certificate-reader` has an available replica.

### 1. Confirm why the Pod is blocked

```bash
k get pods -n exam-tls
k describe deployment certificate-reader -n exam-tls
k get events -n exam-tls --sort-by=.metadata.creationTimestamp
```

The volume refers to the missing Secret `site-tls`. Keep that volume and its `/tls` mount.

### 2. Create or update the Secret from the supplied files

```bash
k create secret tls site-tls -n exam-tls \
  --cert=.cks-state/jumpbox/tls.crt \
  --key=.cks-state/jumpbox/tls.key \
  --dry-run=client -o yaml | k apply -f -
```

The command reads the supplied certificate and matching key. Restart the Deployment so a new Pod mounts the Secret immediately. The original Pod may still be waiting for kubelet to retry its earlier failed mount.

### 3. Verify recovery

```bash
k rollout restart deployment/certificate-reader -n exam-tls
k rollout status deployment/certificate-reader -n exam-tls --timeout=180s
k get secret site-tls -n exam-tls
k get deployment certificate-reader -n exam-tls
k exec -n exam-tls deployment/certificate-reader -- ls -l /tls
```

**Done when:** the Secret type is `kubernetes.io/tls`, the Deployment shows `1/1` Ready and `/tls` contains `tls.crt` and `tls.key`. The existing mount must still be read-only. Do not print the private key.

---

## Task 03 | Build and scan a hardened image

From `secon_version`, build and scan the starter image first:

```bash
q3=../.cks-state/jumpbox/exam/q3
export DOCKER_HOST="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"
docker build --network=none -t cks-q3:before "$q3"
trivy image --image-src docker --skip-db-update --scanners vuln --severity HIGH,CRITICAL cks-q3:before > "$q3/before-scan.txt"
vim "$q3/Dockerfile"
```

Change `FROM` to `FROM alpine:3.24`, delete the `COPY build-cache.bin` line, and change `USER root` to `USER nobody`. Keep the application copy, label, and command.

```bash
docker build --network=none -t cks-q3:after "$q3"
trivy image --image-src docker --skip-db-update --scanners vuln --severity HIGH,CRITICAL cks-q3:after > "$q3/after-scan.txt"
docker image inspect -f '{{.RepoTags}} {{.Size}}' cks-q3:before cks-q3:after
grep 'Total:' "$q3/"*-scan.txt
./k8s-sim.sh score --task 3
```

Check that the second image is smaller and compare the Trivy totals. The result depends on the cached vulnerability database. Zero findings are unnecessary for full credit.

---

## Task 04 | Capture process execution with Falco

Edit `../.cks-state/jumpbox/exam/falco_rules.local.yaml`. Replace the starter condition and output with:

```yaml
  condition: evt.type in (execve, execveat) and container.id in (q4_target_ids)
  output: "%evt.time,%user.uid,%proc.name"
```

From `secon_version`, run:

```bash
./k8s-sim.sh falco-capture > ../.cks-state/jumpbox/exam/falco-incident.txt
./k8s-sim.sh score --task 4
```

The runner fills `q4_target_ids` with the target container’s Docker ID for that capture. Falco observes both containers for 20 seconds and the rule emits one comma-delimited incident per line from the target.

---

## Task 05 | Triage immutable Pods

On `cks-lab`, list the settings beside each Pod name:

```bash
kubectl -n exam-immutable get pods -o custom-columns='NAME:.metadata.name,PRIVILEGED:.spec.containers[*].securityContext.privileged,READ_ONLY:.spec.containers[*].securityContext.readOnlyRootFilesystem'
```

Delete every Pod whose `PRIVILEGED` column is `true` or whose `READ_ONLY` column is `false` or `<none>`. Substitute the three names from your output:

```bash
kubectl -n exam-immutable delete pod POD1 POD2 POD3
kubectl -n exam-immutable get pods
```

The original compliant Pod should be the only one left and should show `1/1` Ready.

---

## Task 06 | Configure API auditing

**Where:** inside `cks-lab`. **Result:** an all-request Metadata policy plus flags and mounts in the copied API server manifest. Automatic CONFIG checks; live enforcement is not tested.

### 1. Connect and write the policy

**Mac:**

```bash
./k8s-sim.sh ssh
```

**Inside cks-lab:**

```bash
cat > /opt/cks-lab/audit/audit-policy.yaml <<'YAML'
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
- level: Metadata
YAML
```

This rule covers every request and records metadata without request/response bodies. It includes operations on Secrets without recording their values.

### 2. Add the audit arguments

```bash
vim /opt/cks-lab/exam/kube-apiserver.yaml
```

Find the API server container's existing `command:` list and add these arguments with the same indentation as its other arguments. Update existing entries instead of duplicating them.

```yaml
- --audit-policy-file=/opt/cks-lab/audit/audit-policy.yaml
- --audit-log-path=/var/log/k8s/audit.log
- --audit-log-maxbackup=2
- --audit-log-maxage=7
- --audit-log-maxsize=10
```

### 3. Add the two mounts and corresponding volumes

In the API server container's **existing `volumeMounts:` list**, append:

```yaml
- name: cks-audit-policy
  mountPath: /opt/cks-lab/audit
  readOnly: true
- name: cks-audit-logs
  mountPath: /var/log/k8s
  readOnly: false
```

In the Pod's **existing `spec.volumes:` list**, append:

```yaml
- name: cks-audit-policy
  hostPath:
    path: /opt/cks-lab/audit
    type: Directory
- name: cks-audit-logs
  hostPath:
    path: /var/log/k8s
    type: DirectoryOrCreate
```

These are list entries, not complete manifests. Preserve all existing certificate mounts, volumes and API server flags. The policy path inside the container must match the flag; the log directory needs a writable mount.

### 4. Review the saved copy

```bash
cat /opt/cks-lab/audit/audit-policy.yaml
grep -n -E 'audit-|cks-audit|/var/log/k8s' /opt/cks-lab/exam/kube-apiserver.yaml
kubectl get nodes
exit
```

**Done locally when:** the policy, five flags and both mount/volume pairs are correct. There will be no new audit log from this file-only exercise. On a disposable live control plane, verify actual Metadata events and rotation after applying its real configuration. [Audit configuration reference](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/).

---

## Task 07 | Restrict namespace ingress

**Where:** Mac. **Result:** only the allowed namespace can reach the backend on TCP/8080.

### 1. Apply the two policies

```bash
k apply -f - <<'YAML'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: exam-backend
spec:
  podSelector: {}
  policyTypes: [Ingress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-client-namespace
  namespace: exam-backend
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Ingress]
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: exam-allowed
    ports:
    - protocol: TCP
      port: 8080
YAML
```

The first policy isolates every backend Pod for ingress. The second adds one allowed source and destination port for `app=api`. Neither policy restricts egress.

### 2. Find the backend Pod IP and confirm healthy test endpoints

```bash
k get pods -n exam-backend -o wide
k get pod probe -n exam-allowed
k get pod probe -n exam-denied
BACKEND_IP=$(k get pod -n exam-backend -l app=api -o jsonpath='{.items[0].status.podIP}')
printf 'Backend IP: %s\n' "$BACKEND_IP"
```

All three `probe` Pods and the backend must be running. Test the Pod IP so DNS policy does not affect the result.

### 3. Test allowed and blocked sources separately

```bash
k exec -n exam-allowed probe -- wget -q -T 3 -O- "http://$BACKEND_IP:8080"
```

Expected: `cks-network-ok`.

```bash
k exec -n exam-denied probe -- wget -T 3 -O- "http://$BACKEND_IP:8080"
k exec -n exam-backend probe -- wget -T 3 -O- "http://$BACKEND_IP:8080"
```

Expected: both requests time out and return nonzero. A missing Pod, failed `kubectl exec`, or refused connection from a stopped backend is not evidence of correct filtering.

**Done when:** the allowed request succeeds, the other two time out, and workloads remain healthy. If unwanted traffic still succeeds, inspect `k get networkpolicy -n exam-backend -o yaml`; another allow policy can add access.

---

## Task 08 | Expose an application over HTTPS

From `secon_version` on your Mac, use the `k` wrapper defined above. Its file arguments are relative to the parent lab directory.

```bash
tls=.cks-state/jumpbox/exam/q8
a=traefik.ingress.kubernetes.io/router
k -n exam-ingress create secret tls web-tls --cert="$tls/tls.crt" --key="$tls/tls.key"
k -n exam-ingress create ingress web-https --class=cks-traefik \
  --rule='exam.cks.local/*=web:80,tls=web-tls' --annotation="$a.entrypoints=websecure"
k -n exam-ingress create ingress web-http --class=cks-traefik \
  --rule='exam.cks.local/*=web:80' --annotation="$a.entrypoints=web" \
  --annotation="$a.middlewares=redirect-https@file"
./k8s-sim.sh score --task 8
```

Look for three PASS checks. The grader requests HTTP and HTTPS from an in-cluster client and verifies the supplied CA and hostname. The load balancer status can be empty in this ClusterIP lab.

---

## Task 09 | Control ServiceAccount token mounts

**Where:** Mac. **Result:** no automatic token mount, with one explicitly configured read-only projected token.

### 1. Disable automount on the ServiceAccount

```bash
k patch serviceaccount app-sa -n exam-tokens --type=merge --patch '{"automountServiceAccountToken":false}'
```

### 2. Inspect and recreate the misconfigured Pod

The supplied Pod has automount enabled and the wrong projection audience, lifetime, filename, mount directory and mount access. Those Pod fields require recreation. Inspect it, then remove only this exercise Pod:

```bash
k get pod token-client -n exam-tokens -o yaml
k delete pod token-client -n exam-tokens --wait=true
```

Create its corrected replacement with the same image and command:

```bash
k apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: token-client
  namespace: exam-tokens
spec:
  serviceAccountName: app-sa
  automountServiceAccountToken: false
  containers:
  - name: app
    image: busybox:1.37
    command: ["sleep", "86400"]
    volumeMounts:
    - name: api-token
      mountPath: /var/run/secrets/tokens
      readOnly: true
  volumes:
  - name: api-token
    projected:
      sources:
      - serviceAccountToken:
          path: token
          audience: cks-lab
          expirationSeconds: 3600
YAML
```

Deleting and recreating this one Pod removes its previously injected automatic token volume as well as replacing the incorrect explicit projection. Do not delete the namespace or ServiceAccount.

### 3. Verify without printing the token

```bash
k wait --for=condition=Ready pod/token-client -n exam-tokens --timeout=180s
k get serviceaccount app-sa -n exam-tokens -o yaml
k get pod token-client -n exam-tokens -o yaml
k exec -n exam-tokens token-client -- test -s /var/run/secrets/tokens/token
```

The last command should return successfully with no output. Check the two YAML objects for `automountServiceAccountToken: false`, and the Pod for the requested audience, lifetime and read-only mount.

**Done when:** the Pod is Ready, both automount settings are false and the nonempty token is explicitly projected at the requested path. Do not use the token as a test credential for an API with a different audience. [Projection reference](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#serviceaccount-token-volume-projection).

---

## Task 10 | Identify an image through its SBOM

From `secon_version` on your Mac, describe the Deployment:

```bash
./k8s-sim.sh kubectl -n exam-supply describe deployment inventory
```

Under **Containers**, read the **Image** line for `amber` and `cobalt`. Replace `AMBER_IMAGE` and `COBALT_IMAGE` below with those exact image references. The commands use the full Docker Desktop socket and report paths on this Mac. If you use a different checkout or user account, substitute its paths.

```bash
trivy image --docker-host unix:///Users/gabo/.docker/run/docker.sock --image-src docker --format spdx-json AMBER_IMAGE \
  > /Users/gabo/Projects/personal/Kubernetes-lab/CKS-LAB/.cks-state/jumpbox/exam/amber.spdx
trivy image --docker-host unix:///Users/gabo/.docker/run/docker.sock --image-src docker --format spdx-json COBALT_IMAGE \
  > /Users/gabo/Projects/personal/Kubernetes-lab/CKS-LAB/.cks-state/jumpbox/exam/cobalt.spdx
grep libcrypto3 \
  /Users/gabo/Projects/personal/Kubernetes-lab/CKS-LAB/.cks-state/jumpbox/exam/amber.spdx \
  /Users/gabo/Projects/personal/Kubernetes-lab/CKS-LAB/.cks-state/jumpbox/exam/cobalt.spdx
```

Look for the `"name": "libcrypto3"` line. The filename at the start of that line tells you which container to remove. Replace both placeholders in the finding, then edit the Deployment:

```bash
printf '%s\n' '{"container":"MATCHING_CONTAINER","image":"MATCHING_IMAGE","package":"libcrypto3"}' \
  > /Users/gabo/Projects/personal/Kubernetes-lab/CKS-LAB/.cks-state/jumpbox/exam/findings.json
./k8s-sim.sh kubectl -n exam-supply edit deployment inventory
```

Remove the entire entry for the matching container under `spec.template.spec.containers`. Leave the other container and its image in place. Save, wait for the Deployment to recover, then grade Q10.

```bash
./k8s-sim.sh kubectl -n exam-supply rollout status deployment/inventory
./k8s-sim.sh score --task 10
```

---

## Task 11 | Repair a Pod Security violation

**Where:** Mac. **Result:** `locked-app` runs while Restricted enforcement remains enabled.

### 1. Read the admission failure

```bash
k get namespace exam-restricted --show-labels
k describe deployment locked-app -n exam-restricted
k get events -n exam-restricted --sort-by=.metadata.creationTimestamp
```

Events identify the denied settings. A Deployment object can exist even when admission prevents its ReplicaSet from creating Pods.

### 2. Make the application container compliant

```bash
k patch deployment locked-app -n exam-restricted --type=strategic --patch '
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
      - name: app
        securityContext:
          privileged: false
          allowPrivilegeEscalation: false
          capabilities:
            add: null
            drop:
            - ALL
'
```

The Pod-level identity and seccomp settings replace the explicit root identity and Unconfined profile. The container disables privileged execution/escalation, drops capabilities and removes the preconfigured `SYS_ADMIN` addition. In a strategic merge patch, `add: null` deletes that old field; adding `drop: [ALL]` alone would leave the forbidden addition in place. This matches the supplied sleeping workload; other applications may require additional compatibility changes. [Restricted controls](https://kubernetes.io/docs/concepts/security/pod-security-standards/).

### 3. Verify admission and availability

```bash
k rollout status deployment/locked-app -n exam-restricted --timeout=180s
k get pods -n exam-restricted
k get namespace exam-restricted -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}{"\n"}'
```

**Done when:** the Deployment is `1/1` Ready and the label still prints `restricted`. If earlier edits added a conflicting container-level UID, seccomp override or host namespace setting, fix it too; review the newest events if admission still fails.

---

## Task 12 | Remove unauthorized Docker access

Run `./k8s-sim.sh docker-host` from your Mac, then repair the socket and revoke both new and existing guest access:

```bash
delgroup q13guest docker
chown root:docker /var/run/docker.sock
chmod 0660 /var/run/docker.sock
kill "$(cat /tmp/cks-q13-guest.pid)"
exit
```

Run `./k8s-sim.sh score --task 12` to check the operator, guest and old session against the local daemon.

---

## Task 13 | Require Cilium mutual authentication

In `../.cks-state/jumpbox/exam/q13-policy.yaml`, set the application namespace rule’s `authentication.mode` to `required`. The separate `fromEntities: [host]` rule keeps its mode `disabled`. Both rules are limited to TCP/8080.

```bash
./k8s-sim.sh ops-kubectl apply -f - < ../.cks-state/jumpbox/exam/q13-policy.yaml
./k8s-sim.sh score --task 13
```

The grader checks actual cross-node traffic and Cilium’s authentication map, the blocked client, and the host exception.

---

## Task 14 | Require Istio mTLS for one workload

From your Mac, apply the policy to the target workload only:

```bash
./k8s-sim.sh ops-kubectl apply -f - <<'YAML'
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: mesh-web-strict
  namespace: exam-istio
spec:
  selector:
    matchLabels: {app: mesh-web}
  mtls: {mode: STRICT}
YAML
./k8s-sim.sh score --task 14
```

The sidecar client should reach `mesh-web`. The plaintext client should be blocked there and still reach `status-web`.

---

## Task 15 | Grant least-privilege ConfigMap access

Using the Mac's `k` wrapper:

```bash
k -n exam-rbac create role storefront-reader --verb=get --resource=configmaps \
  --resource-name=storefront-config
k -n exam-rbac create rolebinding storefront-reader --role=storefront-reader \
  --serviceaccount=exam-rbac:storefront
./k8s-sim.sh score --task 15
```

The grader checks actual Kubernetes authorization decisions for both the permitted read and denied operations.

---

## Task 16 | Apply kernel security profiles

From your Mac, enter `cks-lab` with `./k8s-sim.sh ssh`. Copy the supplied profile and open the Deployment:

```bash
sudo cp /opt/cks-lab/kernel/cks-deny-uname.json /var/lib/kubelet/seccomp/cks-deny-uname.json
sudo chmod 0644 /var/lib/kubelet/seccomp/cks-deny-uname.json
kubectl -n exam-kernel edit deployment syscall-probe
```

Under `spec.template.spec`, add this Pod-level security context alongside `containers`. If `securityContext` already exists there, add `seccompProfile` to it.

```yaml
securityContext:
  seccompProfile:
    type: Localhost
    localhostProfile: cks-deny-uname.json
```

Save the Deployment and wait for the rollout. List the Pods by creation time, then substitute the newest Pod's name in the logs command.

```bash
kubectl -n exam-kernel rollout status deployment/syscall-probe
kubectl -n exam-kernel get pods -l app=syscall-probe --sort-by=.metadata.creationTimestamp
kubectl -n exam-kernel logs POD_NAME
```

Look for `blocked`. Then open the AppArmor Deployment:

```bash
kubectl -n exam-kernel edit deployment file-writer
```

Under `spec.template.spec`, add this Pod-level security context. Save and leave `file-writer` at zero replicas.

```yaml
securityContext:
  appArmorProfile:
    type: Localhost
    localhostProfile: cks-deny-write
```

---

## Task 17 | Remediate kube-bench CIS findings

From your Mac, enter `cks-lab` with `./k8s-sim.sh ssh`. Run:

```bash
sudo -i
cd /opt/cks-lab/cis
kube-bench run --benchmark cis-1.10 --targets master --check 1.1.1,1.1.2 > before.txt
cat before.txt
chown root:root kube-apiserver.yaml
chmod 600 kube-apiserver.yaml
kube-bench run --benchmark cis-1.10 --targets master --check 1.1.1,1.1.2 > after.txt
cat after.txt
```

Look for two FAIL results before the change and two PASS results afterwards. The bundled config points the original CIS checks at the copied manifest.

---

## Task 18 | Configure live image admission

Enter `cks-lab` with `./k8s-sim.sh ssh`. Apply the policy and namespace-scoped binding:

```bash
kubectl apply -f - <<'YAML'
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: exam-image-tags
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: ["apps"]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["deployments"]
  validations:
  - expression: >-
      object.spec.template.spec.containers.all(c,
        c.image.matches(':[^/:]+$') && !c.image.endsWith(':latest'))
    message: Use an explicit image version tag or digest
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: exam-image-tags-binding
spec:
  policyName: exam-image-tags
  validationActions: [Deny]
  matchResources:
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: exam-admission
YAML
```

From your Mac, run `./k8s-sim.sh score --task 18`. The rubric sends live create and update requests with server-side dry run.

---

## Task 19 | Verify SHA-512 artifact integrity

Enter `cks-lab` with `./k8s-sim.sh ssh`. Run:

```bash
sudo -i
cd /opt/cks-lab/artifacts
sha512sum --check SHA512SUMS > verification.txt
cat verification.txt
mkdir -p quarantine
mv -- "$(sed -n 's/: FAILED$//p' verification.txt)" quarantine/
```

One mismatch is expected. Save the original verification results before moving the failed artifact. From your Mac, run `./k8s-sim.sh score --task 19`.

---

## Review your attempt

Back on your **Mac in `secon_version`**:

```bash
./k8s-sim.sh score
./k8s-sim.sh score --task 1
./k8s-sim.sh time
```

The current revision grades all **107 points** locally. Older attempts use their original scoring rules. Tasks 1 and 6 receive `PASS CONFIG` or `FAIL CONFIG`, followed by individual requirements. They earn their task weight only when every check passes. `MANUAL` means the remaining task requires external evidence that this simulator cannot verify automatically. `ERROR` means evidence could not be read, not that the task was necessarily solved incorrectly. See [EXAM-NOTES.md](EXAM-NOTES.md) for the full breakdown.

Use this guide to review individual tasks without restarting. Run `./k8s-sim.sh start` only when you want to archive the current attempt and create a fresh exam.
