"""Owned Docker fixtures for the package upgrade, daemon access, and Cilium tasks."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import score as core

HERE = Path(__file__).resolve().parent
DIRECTORY = core.STATE / 'ops'
METADATA = DIRECTORY / 'state.json'
KUBECONFIG = DIRECTORY / 'kubeconfig'
KIND = core.STATE / 'kind-v0.33.0'
NODE_IMAGE = 'kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0'
DOCKER_IMAGE = 'docker:29-dind@sha256:788c403e819858c41171119a6fa32ac79431d3ea5b50596a9712a5a7db5a1679'
UPGRADE_NS = 'exam-upgrade'
TARGET_VERSION = '1.35.8'
PACKAGES = ('kubeadm', 'kubectl', 'kubelet')
WORKER_VERSION = '1.35.7'
KUBEADM_MARKER = '# cks-q10-starting-worker'
BODY = 'q14-invoices'
KIND_CONFIG = """kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 10.232.0.0/16
  serviceSubnet: 10.233.0.0/16
nodes:
- role: control-plane
- role: worker
  extraPortMappings:
  - containerPort: 2222
    hostPort: 0
    listenAddress: "127.0.0.1"
"""
KIND_RELEASES = {
    'arm64': '0c8c7dbe5e23594a198b786c4bc13dacc101fa6196b0cb0b23a1ca44e61f4b4f',
    'x86_64': '5a99f26f57246dc9319dd294803313197a0f34d33c525b3ea8b655db5916ece0',
}
DOCKER_PROOF = r"""
set -eu
socket=/var/run/docker.sock
docker version --format '{{.Server.Version}}' >/dev/null
docker_group=$(getent group docker | cut -d: -f3)
guest_uid=$(id -u q13guest)
if id -G q13guest | grep -qw "$docker_group"; then echo guest-member; fi
if [ -S "$socket" ] && [ "$(stat -c '%U:%G:%a' "$socket")" = root:docker:660 ]; then echo socket; fi
if su -s /bin/sh q13operator -c 'docker version --format "{{.Server.Version}}"' >/dev/null 2>&1; then
    echo operator
fi
if su -s /bin/sh q13guest -c 'docker version --format "{{.Server.Version}}"' >/dev/null 2>&1; then
    echo guest-access
fi
for status in /proc/[0-9]*/status; do
    [ -r "$status" ] || continue
    if awk -v uid="$guest_uid" -v gid="$docker_group" '
        /^Uid:/ { guest = ($2 == uid || $3 == uid) }
        /^Gid:/ { group = ($2 == gid || $3 == gid || $4 == gid || $5 == gid) }
        /^Groups:/ { for (i = 2; i <= NF; i++) if ($i == gid) group = 1 }
        END { exit !(guest && group) }
    ' "$status" 2>/dev/null; then
        echo old-session
        break
    fi
done
"""


def run(args, *, timeout=60, input_data=None, check=True):
    try:
        result = subprocess.run([str(x) for x in args], text=True, capture_output=True,
                                input=input_data, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise core.EvidenceError(f'{args[0]} could not complete: {error}') from error
    if check and result.returncode:
        # Diagnostics from commands that may emit kubeconfigs are not printed.
        diagnostic = result.stderr.strip().splitlines()
        raise core.EvidenceError(f'{Path(args[0]).name} {args[1]} failed: '
                                 f'{diagnostic[-1] if diagnostic else result.returncode}')
    return result


def kubectl_args():
    return ['kubectl', '--kubeconfig', str(KUBECONFIG)]


def k(*args, **kwargs):
    return run([*kubectl_args(), *args], **kwargs).stdout


def get(*args):
    return json.loads(k('get', *args, '-o', 'json', '--request-timeout=15s'))


def apply(*objects):
    k('apply', '-f', '-', input_data=json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': objects}))


def node(name, *args, **kwargs):
    return run(['docker', 'exec', name, *args], **kwargs).stdout


def rollout(namespace, target, seconds=240):
    k('-n', namespace, 'rollout', 'status', target, f'--timeout={seconds}s', timeout=seconds + 15)


def namespace(name):
    return {'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': name}}


def deploy(ns, name, hostname, command, **pod_spec):
    labels = {'app': name}
    container = {'name': 'app', 'image': 'busybox:1.37', 'command': command}
    container.update(pod_spec.pop('container', {}))
    return {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': name, 'namespace': ns},
            'spec': {'replicas': 1, 'selector': {'matchLabels': labels},
                     'template': {'metadata': {'labels': labels}, 'spec': {
                         'nodeSelector': {'kubernetes.io/hostname': hostname},
                         'terminationGracePeriodSeconds': 2,
                         'tolerations': [{'key': 'node-role.kubernetes.io/control-plane',
                                          'operator': 'Exists', 'effect': 'NoSchedule'}],
                         'containers': [container], **pod_spec,
                     }}}}


def ensure_kind():
    architecture = platform.machine()
    if platform.system() != 'Darwin' or architecture not in KIND_RELEASES:
        raise core.EvidenceError('The auxiliary lab bootstrap currently supports Docker on macOS.')
    digest = KIND_RELEASES[architecture]
    if KIND.is_file() and hashlib.sha256(KIND.read_bytes()).hexdigest() == digest:
        return
    arch = 'arm64' if architecture == 'arm64' else 'amd64'
    temp = KIND.with_suffix('.download')
    try:
        run(['curl', '-fsSL', '--retry', '2', '-o', temp,
             f'https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-darwin-{arch}'],
            timeout=180)
        if hashlib.sha256(temp.read_bytes()).hexdigest() != digest:
            raise core.EvidenceError('Downloaded kind does not match the pinned release checksum.')
        temp.chmod(0o700)
        temp.replace(KIND)
    finally:
        temp.unlink(missing_ok=True)


def save(state):
    temp = METADATA.with_suffix('.tmp')
    temp.write_text(json.dumps(state))
    temp.chmod(0o600)
    temp.replace(METADATA)


def state():
    data = json.loads(METADATA.read_text())
    if not re.fullmatch(r'cks-ops-[0-9a-f]{12}', data['cluster']):
        raise core.EvidenceError('Auxiliary cluster ownership record is invalid.')
    return data


def owned_container(name, identifier):
    return bool(identifier and run(['docker', 'container', 'inspect', '-f', '{{.Id}}', name],
                                   check=False).stdout.strip() == identifier)


def cleanup():
    if not METADATA.exists():
        return
    data = state()
    cluster = data['cluster']
    ids = {role: run(['docker', 'container', 'inspect', '-f', '{{.Id}}', f'{cluster}-{role}'],
                     check=False).stdout.strip() for role in ('control-plane', 'worker', 'docker')}
    for role, key in (('control-plane', 'control_id'), ('worker', 'worker_id'), ('docker', 'docker_id')):
        if ids[role] and data.get(key) != ids[role] and not data.get('provisioning'):
            raise core.EvidenceError(f'Refusing to remove {cluster}-{role}: ownership mismatch.')
    if ids['docker'] and data.get('docker_id') == ids['docker']:
        run(['docker', 'rm', '-f', '-v', cluster + '-docker'])
    if ids['control-plane'] or ids['worker'] or data.get('provisioning'):
        run([KIND, 'delete', 'cluster', '--name', cluster, '--kubeconfig', KUBECONFIG], timeout=120)
    shutil.rmtree(DIRECTORY)


def docker_proof(data):
    host = data['cluster'] + '-docker'
    if not owned_container(host, data.get('docker_id')):
        raise core.EvidenceError('Q13 Docker host ownership cannot be verified.')
    return set(node(host, 'sh', '-ec', DOCKER_PROOF).splitlines())


def start_docker(data):
    host = data['cluster'] + '-docker'
    data['docker_id'] = run([
        'docker', 'run', '--detach', '--rm', '--name', host, '--network', 'none',
        '--privileged', '--entrypoint', '/bin/sh', DOCKER_IMAGE, '-c',
        (HERE / 'ops-docker.sh').read_text(),
    ], timeout=300).stdout.strip()
    save(data)
    for _ in range(25):
        result = run(['docker', 'exec', host, 'test', '-s', '/tmp/cks-q13-guest.pid'], check=False)
        if result.returncode == 0:
            break
        time.sleep(0.5)
    proof = docker_proof(data)
    if proof != {'guest-member', 'guest-access', 'operator', 'old-session'}:
        raise core.EvidenceError('Q13 did not start with the expected socket, user and old session.')


def ready_pod(ns, app):
    return next((pod for pod in get('pods', '-n', ns, '-l', f'app={app}')['items']
                 if not pod['metadata'].get('deletionTimestamp') and core.ready(pod)), None)


def prepare_worker_ssh(worker):
    key = DIRECTORY / 'worker-key'
    known_hosts = DIRECTORY / 'worker-known-hosts'
    config = DIRECTORY / 'worker-ssh.conf'
    run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key])
    run(['docker', 'exec', '-i', worker, 'sh', '-ec', r"""
install -d -m 0700 /root/.ssh
cat > /root/.ssh/authorized_keys
chmod 0600 /root/.ssh/authorized_keys
install -d -m 0755 /run/sshd
ssh-keygen -A
systemd-run --unit=cks-q10-sshd /usr/sbin/sshd -D -p 2222 -f /dev/null \
  -o UsePAM=yes -o PermitRootLogin=prohibit-password \
  -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
  -o DisableForwarding=yes
"""], input_data=key.with_suffix('.pub').read_text())
    binding = run(['docker', 'port', worker, '2222/tcp']).stdout.strip()
    match = re.fullmatch(r'127\.0\.0\.1:(\d+)', binding)
    if not match:
        raise core.EvidenceError('Q10 worker SSH requires a localhost-only Docker port.')
    host_key = node(worker, 'cat', '/etc/ssh/ssh_host_ed25519_key.pub').strip()
    known_hosts.write_text(f'{worker} {host_key}\n')
    config.write_text(f"""Host {worker}
    HostName 127.0.0.1
    Port {match[1]}
    User root
    IdentityFile {json.dumps(str(key))}
    IdentitiesOnly yes
    UserKnownHostsFile {json.dumps(str(known_hosts))}
    HostKeyAlias {worker}
    StrictHostKeyChecking yes
""")
    for _ in range(10):
        probe = run(['ssh', '-F', config, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=2',
                     worker, 'hostname'], timeout=5, check=False)
        if probe.returncode == 0 and probe.stdout.strip() == worker:
            return
        time.sleep(1)
    raise core.EvidenceError(f'Q10 worker SSH readiness failed: {probe.stderr.strip() or probe.stdout.strip()}')


def prepare_upgrade(data):
    worker = data['cluster'] + '-worker'
    node(worker, 'bash', '-ec', (HERE / 'ops-worker.sh').read_text(), timeout=300)
    prepare_worker_ssh(worker)
    # A harmless kubelet config marker helps verify kubeadm rewrote the file.
    node(worker, 'sh', '-ec', f'printf "\\n%s\\n" "{KUBEADM_MARKER}" >> /var/lib/kubelet/config.yaml')
    for _ in range(30):
        current = get('node', worker)
        if node_ready(current, WORKER_VERSION):
            break
        time.sleep(1)
    else:
        raise core.EvidenceError('Q10 worker did not become Ready at the older patch version.')
    actual_server = json.loads(k('version', '-o', 'json'))['serverVersion']['gitVersion']
    if actual_server != 'v' + TARGET_VERSION:
        raise core.EvidenceError('Q10 control plane does not report the expected target patch.')
    apply(namespace(UPGRADE_NS), {
        'apiVersion': 'v1', 'kind': 'PersistentVolumeClaim',
        'metadata': {'name': 'data', 'namespace': UPGRADE_NS},
        'spec': {'accessModes': ['ReadWriteOnce'], 'storageClassName': 'standard',
                 'resources': {'requests': {'storage': '32Mi'}}},
    }, deploy(UPGRADE_NS, 'workload', worker, ['sleep', '14400'],
              container={'volumeMounts': [{'name': 'data', 'mountPath': '/data'}]},
              volumes=[{'name': 'data', 'persistentVolumeClaim': {'claimName': 'data'}}]))
    rollout(UPGRADE_NS, 'deploy/workload')
    token = secrets.token_hex(16)
    for _ in range(10):
        pod = ready_pod(UPGRADE_NS, 'workload')
        if pod and run([*kubectl_args(), '-n', UPGRADE_NS, 'exec', pod['metadata']['name'],
                        '--', 'sh', '-c', 'printf %s "$1" > /data/record', 'seed', token],
                       check=False).returncode == 0:
            break
        time.sleep(1)
    else:
        raise core.EvidenceError('Q10 could not seed the workload’s persistent volume.')
    data['upgrade'] = {'node_uid': current['metadata']['uid'], 'pod_uid': pod['metadata']['uid'],
                       'claim_uid': get('pvc', 'data', '-n', UPGRADE_NS)['metadata']['uid'], 'token': token}


def node_ready(obj, version):
    return (obj.get('status', {}).get('nodeInfo', {}).get('kubeletVersion') == 'v' + version
            and any(c['type'] == 'Ready' and c['status'] == 'True' for c in obj['status']['conditions']))


def grade_upgrade(data):
    worker = data['cluster'] + '-worker'
    initial = data['upgrade']
    current = get('node', worker)
    same_node = current['metadata']['uid'] == initial['node_uid']
    installed = node(worker, 'dpkg-query', '-W', '-f=${Version}\n', *PACKAGES).splitlines()
    holds = set(node(worker, 'apt-mark', 'showhold').splitlines())
    config = node(worker, 'cat', '/var/lib/kubelet/config.yaml')
    backup = node(worker, 'sh', '-ec',
                  'if [ -d /etc/kubernetes/tmp ]; then find /etc/kubernetes/tmp '
                  '-name config.yaml -exec grep -lFx -- "$1" {} \\; ; fi',
                  'backup', KUBEADM_MARKER)
    completed = same_node and node_ready(current, TARGET_VERSION) and not current['spec'].get('unschedulable')
    pod = ready_pod(UPGRADE_NS, 'workload')
    claims = get('pvc', '-n', UPGRADE_NS)['items']
    original_claim = any(c['metadata']['name'] == 'data' and c['metadata']['uid'] == initial['claim_uid']
                         for c in claims)
    recovered = False
    if pod and pod['metadata']['uid'] != initial['pod_uid'] and pod['spec']['nodeName'] == worker and original_claim:
        data_file = run([*kubectl_args(), '-n', UPGRADE_NS, 'exec', pod['metadata']['name'],
                         '--', 'cat', '/data/record'], check=False)
        recovered = data_file.returncode == 0 and data_file.stdout.strip() == initial['token']
    return [
        (2, same_node and installed == [TARGET_VERSION + '-1.1'] * len(PACKAGES)
         and set(PACKAGES) <= holds, 'Target kubeadm, kubectl and kubelet packages are installed and held'),
        (2, same_node and KUBEADM_MARKER not in config and bool(backup.strip()),
         'kubeadm refreshed the worker configuration and backed up the prior file'),
        (1, completed, 'Original worker reports the target patch, Ready and schedulable'),
        (2, completed and recovered, 'Workload was recreated on the worker with its original persistent data'),
    ]


def grade_docker(data):
    proof = docker_proof(data)
    return [
        (1, 'guest-member' not in proof, 'Guest is no longer in the docker group'),
        (2, {'socket', 'operator'} <= proof and 'guest-access' not in proof,
         'Socket is root:docker 0660; operator works and guest Docker access is denied'),
        (2, 'old-session' not in proof, 'No guest process retains the effective Docker group'),
    ]


def mesh_policy():
    ports = [{'ports': [{'port': '8080', 'protocol': 'TCP'}]}]
    return {
        'apiVersion': 'cilium.io/v2', 'kind': 'CiliumNetworkPolicy',
        'metadata': {'name': 'invoices-auth', 'namespace': 'exam-mesh'},
        'spec': {
            'endpointSelector': {'matchLabels': {'app': 'invoices'}},
            'ingress': [
                {'fromEndpoints': [{'matchLabels': {'k8s:io.kubernetes.pod.namespace': 'exam-allowed'}}],
                 'authentication': {'mode': 'required'}, 'toPorts': ports},
                {'fromEntities': ['host'], 'authentication': {'mode': 'disabled'}, 'toPorts': ports},
            ],
        },
    }


def agent_command(host, *args):
    agents = get('pods', '-n', 'kube-system', '-l', 'k8s-app=cilium',
                 '--field-selector', f'spec.nodeName={host}')['items']
    ready = next((p for p in agents if core.ready(p)), None)
    if not ready:
        raise core.EvidenceError('No Ready Cilium agent on the target node.')
    return k('-n', 'kube-system', 'exec', ready['metadata']['name'], '-c', 'cilium-agent',
             '--', 'cilium-dbg', *args)


def peer_response(pod, url):
    metadata = pod['metadata']
    return k('-n', metadata['namespace'], 'exec', metadata['name'], '--',
             'sh', '-c', 'wget -q -T 2 -O- "$1" || printf BLOCKED', 'probe', url).strip()


def identity(pod):
    metadata = pod['metadata']
    endpoint = get('ciliumendpoint', metadata['name'], '-n', metadata['namespace'])
    return int(endpoint['status']['identity']['id'])


def grade_mesh():
    target = ready_pod('exam-mesh', 'invoices')
    allowed = ready_pod('exam-allowed', 'probe')
    denied = ready_pod('exam-denied', 'probe')
    if not all((target, allowed, denied)):
        raise core.EvidenceError('Q14 requires the original application and clients to be Ready.')
    expected = mesh_policy()['spec']
    policies = get('ciliumnetworkpolicies', '-n', 'exam-mesh')['items']
    required = {json.dumps(rule, sort_keys=True) for rule in expected['ingress']}
    configured = any(
        p['spec'].get('endpointSelector') == expected['endpointSelector']
        and {json.dumps(rule, sort_keys=True) for rule in p['spec'].get('ingress', [])} == required
        for p in policies
    )
    host = target['spec']['nodeName']
    url = f'http://{target["status"]["podIP"]}:8080/'
    accessible = peer_response(allowed, url) == BODY
    for _ in range(4):
        if accessible or not configured:
            break
        time.sleep(1)
        accessible = peer_response(allowed, url) == BODY
    denied_ok = peer_response(denied, url) == 'BLOCKED'
    local = run(['docker', 'exec', host, 'curl', '-fsS', '--max-time', '3', url], check=False)
    authenticated = False
    if configured and accessible and allowed['spec']['nodeName'] != host:
        source_id, target_id = identity(allowed), identity(target)
        records = json.loads(agent_command(host, 'bpf', 'auth', 'list', '-o', 'json')) or []
        authenticated = any(
            row['LocalIdentity'] == target_id and row['RemoteIdentity'] == source_id
            and row['AuthType'] == 1 and row['RemoteNodeID'] != 0
            and datetime.fromisoformat(row['Expiration'].replace('Z', '+00:00')) > datetime.now(timezone.utc)
            for row in records)
    return [
        (2, configured, 'Policy scopes required authentication to the allowed namespace and TCP/8080'),
        (2, authenticated and denied_ok, 'Cross-node client authenticates in Cilium and the other namespace is blocked'),
        (2, configured and local.returncode == 0 and local.stdout.strip() == BODY,
         'Local host reaches the service through its separate exception'),
    ]


def prepare_mesh(data):
    cluster = data['cluster']
    worker, control = cluster + '-worker', cluster + '-control-plane'
    server = ['sh', '-ec',
              f'mkdir -p /tmp/www; echo {BODY} >/tmp/www/index.html; exec httpd -f -p 8080 -h /tmp/www']
    apply(namespace('exam-mesh'), namespace('exam-allowed'), namespace('exam-denied'),
          deploy('exam-mesh', 'invoices', worker, server),
          deploy('exam-allowed', 'probe', control, ['sleep', '14400']),
          deploy('exam-denied', 'probe', control, ['sleep', '14400']))
    for ns, app in (('exam-mesh', 'invoices'), ('exam-allowed', 'probe'), ('exam-denied', 'probe')):
        rollout(ns, f'deploy/{app}')
    # Confirm this platform can actually authenticate; stage no fixed answer.
    apply(mesh_policy())
    checks = []
    try:
        for _ in range(12):
            checks = grade_mesh()
            if all(passed for _, passed, _ in checks):
                break
            time.sleep(2)
        else:
            missing = ', '.join(label for _, passed, label in checks if not passed)
            raise core.EvidenceError(f'Q14 preflight failed: {missing}')
    finally:
        k('-n', 'exam-mesh', 'delete', 'ciliumnetworkpolicy', 'invoices-auth', '--ignore-not-found')
    # Replace the smoke-test identities so its existing auth entries cannot
    # satisfy the candidate check. Leave no active policy in the starting state.
    for ns, app in (('exam-mesh', 'invoices'), ('exam-allowed', 'probe')):
        previous = identity(ready_pod(ns, app))
        patch = {'spec': {'template': {'metadata': {'labels': {'cks-auth-phase': 'candidate'}}}}}
        k('-n', ns, 'patch', 'deployment', app, '--type=merge', '-p', json.dumps(patch))
        rollout(ns, f'deploy/{app}')
        for _ in range(10):
            pod = ready_pod(ns, app)
            if pod:
                try:
                    if identity(pod) != previous:
                        break
                except core.EvidenceError:
                    pass  # The endpoint record can lag Pod readiness.
            time.sleep(1)
        else:
            raise core.EvidenceError(f'Q14 could not establish a fresh Cilium identity for {ns}/{app}.')


def configure_cilium():
    run(['helm', '--kubeconfig', KUBECONFIG, 'install', 'cilium',
         'oci://quay.io/cilium/charts/cilium', '--version', '1.20.5', '-n', 'kube-system',
         '-f', HERE / 'ops-cilium.yaml'], timeout=240)
    rollout('kube-system', 'ds/cilium', 300)
    rollout('kube-system', 'deploy/cilium-operator', 300)
    rollout('cilium-spire', 'statefulset/spire-server', 300)
    rollout('cilium-spire', 'ds/spire-agent', 300)


def prepare(*, istio=False):
    if shutil.which('helm') is None:
        raise core.EvidenceError('Helm is required for the local Cilium/SPIRE fixture.')
    endpoint = os.environ.get('DOCKER_HOST') or run([
        'docker', 'context', 'inspect', '--format', '{{(index .Endpoints "docker").Host}}',
    ]).stdout.strip()
    if not endpoint.startswith('unix://'):
        raise core.EvidenceError('Select the local Docker Desktop engine before starting the auxiliary lab.')
    ensure_kind()
    cleanup()
    DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
    data = {'cluster': 'cks-ops-' + secrets.token_hex(6), 'provisioning': True}
    config = DIRECTORY / 'kind.yaml'
    config.write_text(KIND_CONFIG)
    save(data)
    try:
        print('Preparing local kubeadm worker, Docker daemon and Cilium/SPIRE fixtures.', flush=True)
        run([KIND, 'create', 'cluster', '--name', data['cluster'], '--image', NODE_IMAGE,
             '--config', config, '--kubeconfig', KUBECONFIG], timeout=480)
        KUBECONFIG.chmod(0o600)
        for role in ('control-plane', 'worker'):
            data[role + '_id'] = run(['docker', 'container', 'inspect', '-f', '{{.Id}}',
                                     data['cluster'] + '-' + role]).stdout.strip()
        data['control_id'] = data.pop('control-plane_id')
        data['provisioning'] = False
        data['cluster_uid'] = get('namespace', 'kube-system')['metadata']['uid']
        save(data)
        print('Waiting for Cilium and SPIRE readiness.', flush=True)
        configure_cilium()
        print('Staging worker packages and checking isolated Docker access.', flush=True)
        prepare_upgrade(data)
        start_docker(data)
        prepare_mesh(data)
        if istio:
            import q15_istio
            print('Preparing the local Istio sidecars and testing plaintext baseline access.', flush=True)
            q15_istio.prepare(data['cluster'] + '-control-plane')
            data['istio'] = True
        save(data)
    except (Exception, KeyboardInterrupt):
        try:
            cleanup()
        except (OSError, core.EvidenceError, ValueError) as cleanup_error:
            print(f'Auxiliary cleanup also failed: {cleanup_error}', file=sys.stderr)
        raise


def active():
    data = state()
    if not data.get('cluster_uid') or get('namespace', 'kube-system')['metadata']['uid'] != data['cluster_uid']:
        raise core.EvidenceError('Auxiliary cluster ownership mismatch.')
    return data


def grade(task):
    if task == 13:
        return grade_docker(state())
    data = active()
    if task == 10:
        return grade_upgrade(data)
    if task == 14:
        return grade_mesh()
    raise ValueError(f'Unexpected auxiliary task {task}')


def archive(directory):
    if not METADATA.exists():
        return
    data = active()
    resources = 'nodes,pods,deployments,persistentvolumeclaims,ciliumnetworkpolicies'
    if data.get('istio'):
        resources += ',peerauthentications.security.istio.io'
    (directory / 'ops-resources.json').write_text(k(
        'get', resources,
        '--all-namespaces', '-o', 'json', '--request-timeout=15s'))
    results = {}
    for task in (10, 13, 14):
        try:
            results[task] = grade(task)
        except (OSError, core.EvidenceError, ValueError, KeyError) as error:
            results[task] = {'error': str(error)}
    if data.get('istio'):
        import q15_istio
        try:
            results[15] = q15_istio.grade()
        except (OSError, core.EvidenceError, ValueError, KeyError) as error:
            results[15] = {'error': str(error)}
    (directory / 'ops-score.json').write_text(json.dumps(results, indent=2) + '\n')


def dispatch(args):
    command, *params = args
    if command == 'cleanup' and not params:
        cleanup()
        return
    if command == 'archive' and len(params) == 1:
        archive(Path(params[0]))
        return
    if command == 'ops-kubectl':
        if not params or any(p.split('=', 1)[0] in ('--kubeconfig', '--context', '--server', '-s') for p in params):
            raise ValueError('Pass kubectl arguments for the local auxiliary cluster without context overrides.')
        active()
        exec_args = kubectl_args() + params
    else:
        data = state()
        if command == 'ops-worker':
            host, identifier = data['cluster'] + '-worker', data.get('worker_id')
        elif command == 'docker-host':
            host, identifier = data['cluster'] + '-docker', data.get('docker_id')
        else:
            raise ValueError(f'Unknown auxiliary command: {command}')
        if not owned_container(host, identifier):
            raise core.EvidenceError('Local auxiliary host ownership mismatch.')
        tty = ['-t'] if sys.stdin.isatty() and sys.stdout.isatty() else []
        exec_args = ['docker', 'exec', '-i', *tty, host, *(params or ['/bin/sh'])]
    os.execvp(exec_args[0], exec_args)


if __name__ == '__main__':
    try:
        dispatch(sys.argv[1:])
    except (OSError, core.EvidenceError, ValueError, KeyError) as error:
        print(f'Auxiliary lab unavailable: {error}', file=sys.stderr)
        sys.exit(1)
