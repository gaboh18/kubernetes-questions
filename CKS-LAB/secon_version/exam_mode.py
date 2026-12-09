#!/usr/bin/env python3
"""A Kubernetes security practice mock. Live, replay, and external tasks are explicit."""
import base64
import json
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
from tempfile import NamedTemporaryFile

# Shared runtime stays in the original simulator directory.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import score as core
from config_grading import ConfigGrader, ConfigurationError, CONFIG_TASKS
import admission_artifacts
import hardening_lab
import q3_image
import q4_falco
import q8_ingress
import q15_istio
import q16_rbac
import ops_lab
from scenario_fixtures import (
    component_fixtures, immutability_pods, immutable_pod, verify_component_faults,
    verify_workload_faults,
)

ROOT, STATE = core.ROOT, core.STATE
FILES = core.JUMPBOX / 'exam'
K = core.KUBECTL
WEIGHTS = [7, 5, 7, 7, 6, 7, 7, 6, 6, 7, 7, 6, 5, 6, 6, 5]
LIVE = {2, 3, 5, 7, 9, 11, 12}
TITLES = [
    'Kubelet and etcd hardening', 'Restore workload with TLS Secret',
    'Dockerfile and Deployment security', 'Runtime investigation and Falco rule',
    'Immutable workload', 'Audit policy and retention', 'Namespace ingress isolation',
    'HTTPS Ingress', 'Explicit ServiceAccount token', 'Worker patch upgrade',
    'SBOM package investigation', 'Repair a Restricted workload', 'Docker daemon access',
    'Cilium mutual authentication', 'Fail-closed image admission', 'API authentication and authorization',
]
HARDENING = (
    ('Apply kernel security profiles', 4, hardening_lab.grade_kernel),
    ('Remediate kube-bench CIS findings', 3, hardening_lab.grade_cis),
)


def apply(obj):
    core.command(K + ['apply', '-f', '-'], json.dumps(obj))


def deployment(name, namespace, containers=None, spec=None):
    return {'apiVersion': 'apps/v1', 'kind': 'Deployment',
            'metadata': {'name': name, 'namespace': namespace},
            'spec': {'replicas': 1, 'selector': {'matchLabels': {'app': name}},
                     'template': {'metadata': {'labels': {'app': name}}, 'spec': spec or {
                         'containers': containers or [{'name': 'app', 'image': 'busybox:1.37', 'command': ['sleep', '86400']}]}}}}


def check_owner():
    uid = (STATE / 'cluster-uid').read_text().strip()
    if not uid or core.get('namespace', 'kube-system').get('metadata', {}).get('uid') != uid:
        raise core.EvidenceError('cluster ownership mismatch')


def prepare_component_fixtures(*, legacy_api=True):
    sources = [core.command(core.PREFIX + ['ssh', '--', 'sudo cat ' + path]) for path in (
        '/var/lib/kubelet/config.yaml', '/etc/kubernetes/manifests/etcd.yaml',
        '/etc/kubernetes/manifests/kube-apiserver.yaml')]
    fixtures = component_fixtures(*sources, legacy_api=legacy_api)
    # Only these fixed staging paths are writable. No active manifest appears
    # on the destination side of any command.
    commands = ['set -eu', 'mkdir -p /opt/cks-lab/exam /opt/cks-lab/audit /opt/cks-lab/image-config']
    for relative, content in fixtures.items():
        encoded = base64.b64encode(content.encode()).decode()
        commands.append('printf %s ' + shlex.quote(encoded) + ' | base64 --decode > ' +
                        shlex.quote('/opt/cks-lab/' + relative))
    core.command(core.PREFIX + ['ssh', '--', '; '.join(commands)])
    uploaded = {relative: core.command(core.PREFIX + ['ssh', '--', 'cat /opt/cks-lab/' + relative])
                .replace('\r\n', '\n') for relative in fixtures}
    if uploaded != fixtures:
        raise core.EvidenceError('staged component fixture verification failed')
    return verify_component_faults(uploaded, legacy_api=legacy_api)


def verify_starting_workloads():
    objects = [
        core.get('deployment', 'locked-app', 'exam-restricted'),
        core.get('serviceaccount', 'app-sa', 'exam-tokens'),
        core.get('pod', 'token-client', 'exam-tokens'),
    ]
    checks = verify_workload_faults(objects, include_build=False, include_immutable=False)
    # Creation/incident tasks must start unfinished too. Data and healthy test
    # endpoints are prerequisites, not repairs performed on the candidate's behalf.
    secrets_list = core.get('secrets', namespace='exam-tls').get('items', [])
    checks['02.missing-secret'] = not any(o['metadata']['name'] == 'site-tls' for o in secrets_list)
    checks['07.no-allow-or-deny-policy'] = not core.get('networkpolicies', namespace='exam-backend').get('items')
    checks['11.both-containers-present'] = len(core.get('deployment', 'inventory', 'exam-supply')['spec']['template']['spec']['containers']) == 2
    q3 = FILES / 'q3'
    checks['03.root-image-user'] = 'USER root' in (q3 / 'Dockerfile').read_text()
    checks['03.build-cache-present'] = (q3 / 'build-cache.bin').is_file()
    for phase in q3_image.BASES:
        checks[f'03.{phase}-scan-missing'] = not (q3 / f'{phase}-scan.txt').exists()
    checks['04.starter-rule'] = (FILES / 'falco_rules.local.yaml').read_text() == q4_falco.NGINX_STARTER
    for name in ('falco-incident.txt', 'findings.json', 'amber.spdx', 'cobalt.spdx'):
        checks['output-missing.' + name] = not (FILES / name).exists()
    if not all(checks.values()):
        raise core.EvidenceError('starting workload audit failed: ' + ', '.join(k for k, value in checks.items() if not value))
    return checks


def prepare_immutability(namespace='exam-immutable'):
    contexts = [
        {'readOnlyRootFilesystem': True},
        {'readOnlyRootFilesystem': False},
        {},
        {'readOnlyRootFilesystem': True, 'privileged': True},
    ]
    secrets.SystemRandom().shuffle(contexts)
    for pod in immutability_pods(namespace, contexts):
        apply(pod)
    core.command(K + ['wait', '-n', namespace, 'pod', '--all', '--for=condition=Ready', '--timeout=120s'],
                 timeout_seconds=130)
    pods = core.get('pods', namespace=namespace)['items']
    safe = [pod for pod in pods if immutable_pod(pod)]
    if len(pods) != 4 or len(safe) != 1 or not all(core.ready(pod) for pod in pods):
        raise core.EvidenceError('Q5 must start with four Ready Pods and only one compliant Pod')
    survivor = safe[0]['metadata']
    return {
        'survivor': {'name': survivor['name'], 'uid': survivor['uid']},
        'offenders': sorted(pod['metadata']['name'] for pod in pods if not immutable_pod(pod)),
    }


def grade_immutability(expected, namespace='exam-immutable'):
    pods = {p['metadata']['name']: p for p in core.get('pods', namespace=namespace)['items']}
    survivor = expected['survivor']
    kept = pods.get(survivor['name'], {})
    checks = [(1, name not in pods, f'Noncompliant Pod {name} removed')
              for name in expected['offenders']]
    unchanged = (kept.get('metadata', {}).get('uid') == survivor['uid']
                 and core.ready(kept) and immutable_pod(kept))
    original_names = {survivor['name'], *expected['offenders']}
    checks.append((3, unchanged and set(pods) <= original_names,
                   'Original compliant Pod stays Ready and no substitute Pods are present'))
    return checks


def setup():
    check_owner()
    FILES.mkdir(parents=True, exist_ok=False)
    q4_falco.prepare()
    image_layers = q3_image.prepare()
    image_attempt = secrets.token_hex(16)
    q3_image.stage(FILES / 'q3', image_attempt)
    component_checks = prepare_component_fixtures(legacy_api=False)
    namespaces = ['exam-tls', 'exam-immutable', 'exam-backend',
                  'exam-allowed', 'exam-denied', 'exam-tokens', 'exam-supply', 'exam-restricted',
                  'exam-ingress']
    for ns in namespaces:
        apply({'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': ns}})
    apply(deployment('certificate-reader', 'exam-tls', spec={
        'containers': [{'name': 'app', 'image': 'busybox:1.37', 'command': ['sleep', '86400'],
                        'volumeMounts': [{'name': 'tls', 'mountPath': '/tls', 'readOnly': True}]}],
        'volumes': [{'name': 'tls', 'secret': {'secretName': 'site-tls'}}]}))
    immutability = prepare_immutability()
    # Give the NetworkPolicy and Ingress backends distinct responses.
    for name, namespace, body in (
        ('api', 'exam-backend', 'cks-network-ok'),
        ('web', 'exam-ingress', q8_ingress.BODY),
    ):
        server = [{'name': 'http', 'image': 'busybox:1.37', 'command': ['sh', '-c',
                   f'mkdir -p /tmp/www; echo {body} > /tmp/www/index.html; exec httpd -f -p 8080 -h /tmp/www'],
                   'ports': [{'containerPort': 8080}], 'readinessProbe': {'tcpSocket': {'port': 8080}}}]
        apply(deployment(name, namespace, server))
    apply({'apiVersion': 'v1', 'kind': 'Service', 'metadata': {'name': 'web', 'namespace': 'exam-ingress'},
           'spec': {'selector': {'app': 'web'}, 'ports': [{'port': 80, 'targetPort': 8080}]}})
    for ns in ('exam-allowed', 'exam-denied', 'exam-backend'):
        apply({'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'probe', 'namespace': ns},
               'spec': {'containers': [{'name': 'probe', 'image': 'busybox:1.37', 'command': ['sleep', '86400']}]}})
    apply({'apiVersion': 'v1', 'kind': 'ServiceAccount', 'metadata': {'name': 'app-sa', 'namespace': 'exam-tokens'},
           'automountServiceAccountToken': True})
    apply({'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'token-client', 'namespace': 'exam-tokens'},
           'spec': {'serviceAccountName': 'app-sa', 'automountServiceAccountToken': True,
                    'containers': [{'name': 'app', 'image': 'busybox:1.37', 'command': ['sleep', '86400'],
                        'volumeMounts': [{'name': 'legacy-token', 'mountPath': '/var/run/secrets/legacy', 'readOnly': False}]}],
                    'volumes': [{'name': 'legacy-token', 'projected': {'sources': [{'serviceAccountToken': {
                        'path': 'old-token', 'audience': 'legacy-api', 'expirationSeconds': 600}}]}}]}})
    # Random container/image assignment requires investigation, not a known name.
    images = list(q3_image.SBOM_IMAGES)
    package_inventory = {}
    for image in images:
        packages = package_names(q3_image.native_docker_image(image, '--format', 'spdx-json'))
        package_inventory[image] = sorted(packages)
        if not packages or (('libcrypto3' in packages) != image.startswith('alpine:')):
            raise core.EvidenceError(f'Q11 fixture {image} has unexpected SBOM packages')
    if secrets.randbelow(2):
        images.reverse()
    candidates = dict(zip(('amber', 'cobalt'), images))
    apply(deployment('inventory', 'exam-supply', [{'name': n, 'image': image, 'command': ['sleep', '86400']}
                                                for n, image in candidates.items()]))
    # Deployment creation succeeds; admission rejects its Pod until repaired.
    core.command(K + ['label', 'namespace', 'exam-restricted', 'pod-security.kubernetes.io/enforce=restricted',
                      'pod-security.kubernetes.io/enforce-version=v1.35', '--overwrite'])
    apply(deployment('locked-app', 'exam-restricted', spec={
        'securityContext': {'runAsNonRoot': False, 'runAsUser': 0, 'seccompProfile': {'type': 'Unconfined'}},
        'containers': [{'name': 'app', 'image': 'busybox:1.37', 'command': ['sleep', '86400'],
                        'securityContext': {'privileged': True, 'allowPrivilegeEscalation': True,
                                            'capabilities': {'add': ['SYS_ADMIN']}}}]}))
    healthy = [('exam-backend', 'api'), ('exam-ingress', 'web'), ('exam-supply', 'inventory')]
    for ns, name in healthy:
        core.command(K + ['rollout', 'status', f'deployment/{name}', '-n', ns, '--timeout=180s'], timeout_seconds=200)
    for ns in ('exam-allowed', 'exam-denied', 'exam-backend'):
        core.command(K + ['wait', '--for=condition=Ready', 'pod/probe', '-n', ns, '--timeout=180s'], timeout_seconds=200)
    core.command(K + ['wait', '--for=condition=Ready', 'pod/token-client', '-n', 'exam-tokens', '--timeout=180s'], timeout_seconds=200)
    # Record a *working* network baseline before the candidate adds policies.
    if not network_probe('exam-allowed') or not network_probe('exam-denied') or not network_probe('exam-backend'):
        raise core.EvidenceError('network baseline failed; mock is not ready')
    q8_ingress.prepare(FILES / 'q8')
    q16_rbac.prepare()
    ops_lab.prepare(istio=True)
    hardening_lab.prepare()
    example = Path(__file__).with_name('examples') / 'cilium-mutual-auth.yaml'
    (FILES / 'q14-policy.yaml').write_text(example.read_text().replace('mode: required', 'mode: disabled', 1))
    (FILES / 'falco_rules.local.yaml').write_text(q4_falco.NGINX_STARTER)
    expected = {'candidates': candidates, 'sbom_packages': package_inventory,
                'removed': next(n for n, image in candidates.items() if image.startswith('alpine:'))}
    workload_checks = verify_starting_workloads()
    admission_artifacts.prepare_admission()
    expected['artifacts'] = admission_artifacts.prepare_artifacts()
    expected['scenario_revision'] = 13
    expected['q5'] = immutability
    expected['q3'] = {'attempt': image_attempt, 'layers': image_layers}
    expected['starting_faults'] = {**component_checks, **workload_checks}
    (STATE / 'exam-expected.json').write_text(json.dumps(expected))
    print(f'Local starting-state audit passed: {len(expected["starting_faults"])} intentionally unfinished checks. External prerequisites remain separate.')


def pods(name, ns):
    return [p for p in core.get('pods', namespace=ns).get('items', []) if p.get('metadata', {}).get('labels', {}).get('app') == name and not p.get('metadata', {}).get('deletionTimestamp')]


def running_deployment(name, ns):
    d = core.get('deployment', name, ns)
    count = d.get('spec', {}).get('replicas', 1)
    s = d.get('status', {})
    return (d if count > 0 and s.get('observedGeneration', 0) >= d.get('metadata', {}).get('generation', 1)
            and s.get('updatedReplicas', 0) == count and s.get('availableReplicas', 0) == count
            and s.get('replicas', 0) == count else None)


def secure_containers(spec, uid=None, restricted=False):
    groups = [spec.get(k, []) for k in ('containers', 'initContainers', 'ephemeralContainers')]
    if not groups[0]:
        return False
    podsc = spec.get('securityContext', {})
    for c in sum(groups, []):
        sc = c.get('securityContext', {})
        if sc.get('privileged', False) is not False or sc.get('allowPrivilegeEscalation') is not False:
            return False
        if uid is not None and (sc.get('runAsUser', podsc.get('runAsUser')) != uid or sc.get('readOnlyRootFilesystem') is not True):
            return False
        if restricted:
            if sc.get('runAsNonRoot', podsc.get('runAsNonRoot')) is not True or sc.get('runAsUser', podsc.get('runAsUser')) == 0:
                return False
            if sc.get('seccompProfile', podsc.get('seccompProfile', {})).get('type') not in ('RuntimeDefault', 'Localhost'):
                return False
            caps = sc.get('capabilities', {})
            if 'ALL' not in caps.get('drop', []) or set(caps.get('add', [])) - {'NET_BIND_SERVICE'}:
                return False
    return not any(spec.get(k, False) for k in ('hostNetwork', 'hostPID', 'hostIPC'))


def check_build(text, spec):
    lines = [s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith('#')]
    stages = [i for i, s in enumerate(lines) if s.upper().startswith('FROM ')]
    if not stages:
        return False
    users = [s.split(None, 1)[1] for s in lines[stages[-1]:] if s.upper().startswith('USER ')]
    return bool(users and users[-1] == 'nobody' and secure_containers(spec, uid=65535))


def exec_text(name, ns, args):
    return core.command(K + ['exec', '-n', ns, name, '--'] + args).strip()


def network_probe(ns):
    clients = core.get('pod', 'probe', ns)
    targets = pods('api', 'exam-backend')
    if not core.ready(clients) or len(targets) != 1 or not core.ready(targets[0]):
        raise core.EvidenceError('network probe endpoints are not Ready')
    ip = targets[0].get('status', {}).get('podIP')
    if not ip:
        raise core.EvidenceError('missing network target IP')
    # A denied wget is represented by controlled output; failed kubectl exec is
    # an EvidenceError, not a successful isolation result.
    script = ('out=$(wget -q -T 3 -O- "$1"); code=$?; '
              'if [ "$code" -eq 0 ]; then printf "ALLOWED:%s" "$out"; '
              'elif [ "$code" -eq 1 ]; then printf BLOCKED; else exit "$code"; fi')
    answer = exec_text('probe', ns, ['sh', '-c', script, 'probe', f'http://{ip}:8080'])
    if answer == 'BLOCKED':
        return False
    if answer != 'ALLOWED:cks-network-ok':
        raise core.EvidenceError('unexpected network response')
    return True


def check_network():
    p = core.get('networkpolicy', 'default-deny-ingress', 'exam-backend').get('spec', {})
    if p.get('podSelector') != {} or p.get('policyTypes') != ['Ingress'] or p.get('ingress'):
        return False
    policies = core.get('networkpolicies', namespace='exam-backend').get('items', [])
    if any('Egress' in policy.get('spec', {}).get('policyTypes', []) for policy in policies):
        return False
    return (network_probe('exam-allowed') and not network_probe('exam-denied')
            and not network_probe('exam-backend') and network_probe('exam-allowed'))


def check_tls():
    secret = core.get('secret', 'site-tls', 'exam-tls')
    if not core.check_tls(secret):
        return False
    d = running_deployment('certificate-reader', 'exam-tls')
    if not d:
        return False
    spec = d['spec']['template']['spec']
    volumes = {v['name'] for v in spec.get('volumes', []) if v.get('secret', {}).get('secretName') == 'site-tls'}
    mounted = any(m.get('name') in volumes and m.get('mountPath') == '/tls' and m.get('readOnly') is True
                  for c in spec.get('containers', []) for m in c.get('volumeMounts', []))
    return mounted and all(
        base64.b64decode(secret.get('data', {}).get(name, ''), validate=True).strip()
        == (core.JUMPBOX / name).read_bytes().strip()
        for name in ('tls.crt', 'tls.key')
    )


def check_token():
    sa = core.get('serviceaccount', 'app-sa', 'exam-tokens')
    p = core.get('pod', 'token-client', 'exam-tokens')
    s = p.get('spec', {})
    if sa.get('automountServiceAccountToken') is not False or s.get('automountServiceAccountToken') is not False or s.get('serviceAccountName') != 'app-sa' or not core.ready(p):
        return False
    containers = s.get('containers', [])
    if len(containers) != 1:
        return False
    app = containers[0]
    if app.get('image') != 'busybox:1.37' or app.get('command') != ['sleep', '86400'] or app.get('args'):
        return False
    for v in s.get('volumes', []):
        for source in v.get('projected', {}).get('sources', []):
            t = source.get('serviceAccountToken', {})
            if t.get('path') == 'token' and t.get('audience') == 'cks-lab' and t.get('expirationSeconds') == 3600:
                if any(m.get('name') == v['name'] and m.get('mountPath') == '/var/run/secrets/tokens' and m.get('readOnly') is True
                       for m in app.get('volumeMounts', [])):
                    return True
    return False


def package_names(text):
    try:
        d = json.loads(text)
    except ValueError:
        fields = {}
        for line in text.splitlines():
            if ': ' in line:
                k, v = line.split(': ', 1); fields.setdefault(k, []).append(v)
        if not any(v.startswith('SPDX-2.') for v in fields.get('SPDXVersion', [])) or 'CC0-1.0' not in fields.get('DataLicense', []) or 'SPDXRef-DOCUMENT' not in fields.get('SPDXID', []) or not fields.get('DocumentNamespace'):
            raise ValueError('not an SPDX document')
        return set(fields.get('PackageName', []))
    if not isinstance(d, dict) or not str(d.get('spdxVersion', '')).startswith('SPDX-2.') or d.get('SPDXID') != 'SPDXRef-DOCUMENT' or d.get('dataLicense') != 'CC0-1.0' or not d.get('documentNamespace'):
        raise ValueError('not an SPDX document')
    return {p['name'] for p in d.get('packages', [])}


def check_supply(expected):
    found = json.loads((FILES / 'findings.json').read_text())
    target = expected['removed']
    if found != {'container': target, 'image': expected['candidates'][target], 'package': 'libcrypto3'}:
        return False
    expected_packages = expected.get('sbom_packages')
    for name, image in expected['candidates'].items():
        packages = package_names((FILES / f'{name}.spdx').read_text())
        if not packages or ('libcrypto3' in packages) != (name == target):
            return False
        if expected_packages is not None:
            # Trivy lists the scanned artifact itself as an SPDX package. The
            # old archive runner used a file path where native Trivy uses a tag.
            artifact_names = {image, '/tmp/cks-q3-image.tar'}
            if packages - artifact_names != set(expected_packages[image]) - artifact_names:
                return False
    d = running_deployment('inventory', 'exam-supply')
    if not d:
        return False
    remaining = {c['name']: c['image'] for c in d['spec']['template']['spec']['containers']}
    return remaining == {n: i for n, i in expected['candidates'].items() if n != target}


def check_runtime(expected):
    incident = json.loads((FILES / 'incident.json').read_text())
    culprit = expected['culprit']
    if incident.get('namespace') != 'exam-runtime' or incident.get('deployment') != culprit:
        return False
    events = [json.loads(line) for line in (FILES / 'runtime-events.jsonl').read_text().splitlines()]
    target = q4_falco.TARGET if expected.get('scenario_revision', 0) >= 3 else '/dev/mem'
    suspicious = [e['output_fields']['k8s.pod.name'] for e in events
                  if e['output_fields']['fd.name'] == target]
    if incident.get('pod') not in suspicious:
        return False
    for name in ('orders', 'ledger', 'reporting'):
        d = core.get('deployment', name, 'exam-runtime')
        if name == culprit:
            if d.get('spec', {}).get('replicas') != 0 or d.get('status', {}).get('replicas', 0) != 0:
                return False
        elif not running_deployment(name, 'exam-runtime'):
            return False
    return True


def check_hardened(name, ns, uid=None, restricted=False):
    d = running_deployment(name, ns)
    if not d or not secure_containers(d['spec']['template']['spec'], uid, restricted):
        return False
    live = pods(name, ns)
    if not live or not all(core.ready(p) and secure_containers(p['spec'], uid, restricted) for p in live):
        return False
    if uid is not None:
        for p in live:
            if exec_text(p['metadata']['name'], ns, ['id', '-u']) != str(uid):
                return False
            flags = exec_text(p['metadata']['name'], ns, ['awk', '$2 == \"/\" {print $4}', '/proc/mounts'])
            if 'ro' not in flags.split(','):
                return False
        return True
    return True


def score_exam(task=None):
    check_owner()
    if not (STATE / 'setup-complete').exists():
        raise core.EvidenceError('setup incomplete')
    expected = json.loads((STATE / 'exam-expected.json').read_text()) if task not in (1, 2, 6, 7, 9) else {}
    checks = {
        2: check_tls,
        3: lambda: check_hardened('build-app', 'exam-build', 65535) and check_build((FILES / 'Dockerfile').read_text(), core.get('deployment', 'build-app', 'exam-build')['spec']['template']['spec']),
        5: lambda: check_hardened('immutable-app', 'exam-immutable', 30000),
        7: check_network,
        9: check_token,
        11: lambda: check_supply(expected),
        12: lambda: core.get('namespace', 'exam-restricted').get('metadata', {}).get('labels', {}).get('pod-security.kubernetes.io/enforce') == 'restricted' and check_hardened('locked-app', 'exam-restricted', restricted=True),
    }
    config_grader = ConfigGrader(lambda path: core.command(core.PREFIX + ['ssh', '--', 'sudo cat ' + shlex.quote(path)]))
    revision = expected.get('scenario_revision', 0)
    current_q4 = revision >= 3
    tasks = list(zip(TITLES, WEIGHTS))
    added_tasks = list(HARDENING) if revision >= 12 else []
    if revision >= 13:
        added_tasks.extend((
            ('Configure live image admission', 4, admission_artifacts.grade_admission),
            ('Verify SHA-512 artifact integrity', 3, lambda: admission_artifacts.grade_artifacts(expected['artifacts'])),
        ))
    tasks.extend((title, weight) for title, weight, _ in added_tasks)
    task_ids = [q for q in range(1, len(tasks) + 1) if revision < 11 or q != 10]
    if task is not None and not 1 <= task <= len(task_ids):
        raise ValueError(f'This attempt has tasks 1 through {len(task_ids)}.')
    if revision >= 6:
        checks.pop(3)
    if revision >= 7:
        checks.pop(5)
    earned = errors = 0
    for number, q in enumerate(task_ids, 1):
        if task is not None and number != task:
            continue
        title, weight = tasks[q - 1]
        available = weight if q in LIVE or q in CONFIG_TASKS else 0
        if q == 4:
            available = weight if current_q4 else 3
        if (q == 8 and revision >= 8) or (q in (10, 13, 14) and revision >= 9):
            available = weight
        status = 'MANUAL'
        task_earned = 0
        details = []
        if q in CONFIG_TASKS and (revision < 10 or q not in (15, 16)):
            try:
                result = config_grader.grade(q)
                status = 'PASS CONFIG' if result.passed else 'FAIL CONFIG'
                task_earned = available if result.passed else 0
                details = [('PASS' if passed else 'FAIL', label) for label, passed in result.checks]
            except ConfigurationError as error:
                status = 'ERROR (no credit)'; errors += 1
                details = [('ERROR', str(error))]
            except (core.EvidenceError, OSError, ValueError, TypeError, KeyError, AttributeError):
                status = 'ERROR (no credit)'; errors += 1
                details = [('ERROR', 'Cannot read or validate configuration; check YAML syntax, duplicate keys/flags and the required files.')]
        if q == 3 and revision >= 6:
            title = 'Build and scan a hardened image'
            try:
                for points, passed, label in q3_image.grade(FILES / 'q3', expected['q3']):
                    details.append(('PASS' if passed else 'FAIL', label))
                    if passed:
                        task_earned += points
                status = 'PASS' if task_earned == weight else 'PARTIAL' if task_earned else 'FAIL'
            except (core.EvidenceError, OSError, ValueError, KeyError, TypeError) as error:
                status = 'ERROR (no credit)'
                details.append(('ERROR', str(error)))
                errors += 1
        if q == 4 and revision >= 4:
            rule_path = FILES / 'falco_rules.local.yaml'
            capture_path = FILES / '.q4-process-capture.json'
            report_path = FILES / 'falco-incident.txt'
            rule_ok = report_ok = False
            if capture_path.exists() and rule_path.exists():
                try:
                    report = report_path.read_text() if report_path.exists() else ''
                    rule_ok, report_ok = q4_falco.saved_capture(
                        rule_path.read_text(), json.loads(capture_path.read_text()), report)
                except (OSError, ValueError, AttributeError):
                    details.append(('ERROR', 'Capture evidence is unreadable. Run falco-capture again.'))
            details.extend([
                ('PASS' if rule_ok else 'FAIL', 'Scoped process execution and output format in the 20-second capture'),
                ('PASS' if report_ok else 'FAIL', 'Saved incident report matches that capture'),
            ])
            task_earned = 4 * rule_ok + 3 * report_ok
            status = 'PASS' if task_earned == weight else 'PARTIAL' if task_earned else 'FAIL'
        elif q == 4:
            try:
                contained = check_runtime(expected)
                task_earned = 3 if contained else 0
                details.append(('PASS' if contained else 'FAIL', 'Attribution and selective containment'))
            except (core.EvidenceError, OSError, ValueError, TypeError, KeyError, AttributeError):
                details.append(('FAIL', 'Incident record or containment evidence unavailable'))
            if current_q4:
                try:
                    rule = (FILES / 'falco_rules.local.yaml').read_text()
                    read, write, scoped = q4_falco.evidence(q4_falco.alerts_for(rule))
                    for passed, label in (
                        (read, 'WARNING alert on read open'), (write, 'WARNING alert on write open'),
                        (scoped, 'One rule covers both opens and ignores the control file'),
                    ):
                        details.append(('PASS' if passed else 'FAIL', label))
                    if read and write and scoped:
                        task_earned += 4
                except (q4_falco.FalcoError, OSError) as error:
                    details.append(('FAIL', f'Falco verification: {error}'))
            status = 'PASS' if task_earned == weight else 'PARTIAL' if task_earned else 'FAIL'
        if q == 5 and revision >= 7:
            title = 'Triage immutable Pods'
            try:
                for points, passed, label in grade_immutability(expected['q5']):
                    details.append(('PASS' if passed else 'FAIL', label))
                    if passed:
                        task_earned += points
                status = 'PASS' if task_earned == weight else 'PARTIAL' if task_earned else 'FAIL'
            except (core.EvidenceError, OSError, ValueError, KeyError, TypeError):
                status = 'ERROR (no credit)'
                details.append(('ERROR', 'Unable to read immutability evidence from the cluster.'))
                errors += 1
        if q == 8 and revision >= 8:
            try:
                for points, passed, label in q8_ingress.grade(FILES / 'q8'):
                    details.append(('PASS' if passed else 'FAIL', label))
                    if passed:
                        task_earned += points
                status = 'PASS' if task_earned == weight else 'PARTIAL' if task_earned else 'FAIL'
            except (core.EvidenceError, OSError, ValueError, KeyError, TypeError):
                status = 'ERROR (no credit)'
                details.append(('ERROR', 'Unable to read or probe the Q8 Traefik fixture.'))
                errors += 1
        if q in (10, 13, 14) and revision >= 9:
            try:
                for points, passed, label in ops_lab.grade(q):
                    details.append(('PASS' if passed else 'FAIL', label))
                    if passed:
                        task_earned += points
                status = 'PASS' if task_earned == weight else 'PARTIAL' if task_earned else 'FAIL'
            except (core.EvidenceError, OSError, ValueError, KeyError, TypeError) as error:
                status = 'ERROR (no credit)'
                details.append(('ERROR', str(error)))
                errors += 1
        if q in (15, 16) and revision >= 10:
            title = 'Istio workload mTLS' if q == 15 else 'Least-privilege ConfigMap RBAC'
            try:
                if q == 15:
                    ops_lab.active()
                live_checks = q15_istio.grade() if q == 15 else q16_rbac.grade()
                for points, passed, label in live_checks:
                    details.append(('PASS' if passed else 'FAIL', label))
                    if passed:
                        task_earned += points
                status = 'PASS' if task_earned == weight else 'PARTIAL' if task_earned else 'FAIL'
            except (core.EvidenceError, OSError, ValueError, KeyError, TypeError) as error:
                status = 'ERROR (no credit)'
                details.append(('ERROR', str(error)))
                errors += 1
        if q > len(WEIGHTS):
            available = weight
            _, _, grader = added_tasks[q - len(WEIGHTS) - 1]
            try:
                for points, passed, label in grader():
                    details.append(('PASS' if passed else 'FAIL', label))
                    if passed:
                        task_earned += points
                status = 'PASS' if task_earned == weight else 'PARTIAL' if task_earned else 'FAIL'
            except (core.EvidenceError, OSError, ValueError, KeyError, TypeError) as error:
                status = 'ERROR (no credit)'
                details.append(('ERROR', str(error)))
                errors += 1
        if q in checks:
            try:
                passed = checks[q]()
                status = 'PASS' if passed else 'FAIL'
                task_earned = available if passed else 0
            except (core.EvidenceError, OSError, ValueError, TypeError, KeyError, AttributeError):
                status = 'ERROR (no credit)'; errors += 1
        earned += task_earned
        if q == 4 and revision >= 4:
            title = 'Falco process capture'
        print(f'{number:02}. {status:20} {title} [earned {task_earned}/{weight}; auto {available}, manual {weight - available}]')
        for outcome, label in details:
            print(f'    {outcome:5} {label}')
    if task is None:
        ceiling = 100 if revision >= 9 else 82 if revision >= 8 else 76 if current_q4 else 72
        if revision >= 11:
            ceiling = sum(tasks[q - 1][1] for q in task_ids)
            print(f'Timed section: {earned}/{ceiling} available points ({earned / ceiling:.1%}).')
        elif revision >= 7:
            print(f'Timed section: {earned}/{ceiling} available points.')
        else:
            print(f'Mock evidence points: {earned}/100; automatic ceiling {ceiling}/100.')
    else:
        print(f'Task {task:02} practice points: {earned}/{tasks[task_ids[task - 1] - 1][1]}.')
    print('CONFIG checks validate saved copies; they do not verify live component behavior.')
    if task is None and revision < 9:
        if revision >= 7:
            supplemental = 3 if revision >= 8 else 4
            print(f'{supplemental} supplemental exercises account for the other {100 - ceiling} practice points.')
        else:
            print(f'{100 - ceiling} points require external/manual evidence.')
    print('No exam pass prediction. Run time for your deadline.')
    return 1 if errors else 0


def main():
    try:
        if sys.argv[1:] == ['setup']:
            setup(); return 0
        if len(sys.argv) == 3 and sys.argv[1] == 'image-sbom':
            check_owner()
            expected = json.loads((STATE / 'exam-expected.json').read_text())
            if expected.get('scenario_revision', 0) < 7:
                raise ValueError('Local image-sbom is available in attempts started with revision 7 or later.')
            print(q3_image.sbom(sys.argv[2]), end='')
            return 0
        if len(sys.argv) == 3 and sys.argv[1] == 'image-scan' and sys.argv[2] in q3_image.BASES:
            check_owner()
            expected = json.loads((STATE / 'exam-expected.json').read_text())
            if expected.get('scenario_revision', 0) < 6:
                raise ValueError('Image scanning is available in attempts started with Q3 revision 6 or later.')
            print(q3_image.scan(FILES / 'q3', sys.argv[2], expected['q3']['attempt']), end='')
            return 0
        if sys.argv[1:] == ['falco-capture']:
            check_owner()
            expected = json.loads((STATE / 'exam-expected.json').read_text())
            revision = expected.get('scenario_revision', 0)
            if revision < 4:
                raise ValueError('Process capture is available in attempts started with Q4 revision 4 or later.')
            capture_path = FILES / '.q4-process-capture.json'
            capture = q4_falco.process_capture(
                (FILES / 'falco_rules.local.yaml').read_text(), 20, nginx=revision >= 5)
            with NamedTemporaryFile(mode='w', dir=FILES, delete=False) as pending:
                json.dump(capture, pending)
            Path(pending.name).replace(capture_path)
            print(capture['report'], end='')
            if not capture['passed']:
                print('Falco capture did not pass. Check the execution filter, scope and output format.', file=sys.stderr)
            return 0 if capture['passed'] else 1
        if sys.argv[1:] == ['falco-check']:
            check_owner()
            expected = json.loads((STATE / 'exam-expected.json').read_text())
            if expected.get('scenario_revision', 0) >= 4:
                raise ValueError('Use falco-capture for the process-execution task in this attempt.')
            if expected.get('scenario_revision', 0) < 3:
                raise ValueError('Local Falco verification is available in attempts started with Q4 revision 3.')
            alerts = q4_falco.alerts_for((FILES / 'falco_rules.local.yaml').read_text())
            shown = set()
            for alert in alerts:
                fields = alert.get('output_fields') or {}
                path = fields.get('fd.name')
                example = (alert['rule'], path, fields.get('evt.is_open_read'), fields.get('evt.is_open_write'))
                if path in (q4_falco.TARGET, q4_falco.CONTROL) and example not in shown:
                    print(alert['output'])
                    shown.add(example)
            passed = all(q4_falco.evidence(alerts))
            print('Falco probe passed.' if passed else 'Falco probe failed. Check warning priority, both access modes and the exact path.')
            return 0 if passed else 1
        if sys.argv[1:] == ['score']:
            return score_exam()
        if len(sys.argv) == 4 and sys.argv[1:3] == ['score', '--task']:
            task = int(sys.argv[3])
            if task >= 1:
                return score_exam(task)
        raise ValueError('Use score [--task NUMBER], or setup, via k8s-sim.sh')
    except (core.EvidenceError, q4_falco.FalcoError, OSError, ValueError, KeyError) as e:
        print(f'Mock unavailable: {e}', file=sys.stderr); return 1


if __name__ == '__main__':
    sys.exit(main())
