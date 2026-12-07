"""Install a local Istio sidecar lab and check live scoped mTLS."""
import json
import time

import ops_lab as ops
import score as core

VERSION = '1.32.1'
CHARTS = 'https://blob.istio.io/istio-release/charts'
NAMESPACE = 'exam-istio'
TARGET = 'mesh-web'
SIBLING = 'status-web'
BODY = {TARGET: 'cks-istio-protected', SIBLING: 'cks-istio-sibling'}
CONTROL_PLANE = 'node-role.kubernetes.io/control-plane'


def install():
    helm = ['helm', '--kubeconfig', ops.KUBECONFIG, 'install']
    charts = ['--repo', CHARTS, '--version', VERSION, '-n', 'istio-system', '--wait', '--timeout', '300s']
    ops.run([*helm, 'istio-base', 'base', *charts, '--create-namespace'], timeout=320)
    ops.run([*helm, 'istiod', 'istiod', *charts,
             '--set-json', 'nodeSelector=' + json.dumps({CONTROL_PLANE: ''}),
             '--set-json', 'tolerations=' + json.dumps([
                 {'key': CONTROL_PLANE, 'operator': 'Exists', 'effect': 'NoSchedule'},
             ])], timeout=320)


def policy(namespace):
    return {'apiVersion': 'security.istio.io/v1', 'kind': 'PeerAuthentication',
            'metadata': {'name': 'mesh-web-strict', 'namespace': namespace},
            'spec': {'selector': {'matchLabels': {'app': TARGET}}, 'mtls': {'mode': 'STRICT'}}}


def fixture(hostname, namespace=NAMESPACE):
    ns = ops.namespace(namespace)
    ns['metadata']['labels'] = {'istio-injection': 'enabled'}
    objects = [ns]
    for app, body in BODY.items():
        cmd = f'mkdir -p /tmp/www; echo {body} >/tmp/www/index.html; exec httpd -f -p 8080 -h /tmp/www'
        objects.append(ops.deploy(namespace, app, hostname, ['sh', '-ec', cmd],
                                  container={'ports': [{'name': 'http', 'containerPort': 8080}]}))
        objects.append({'apiVersion': 'v1', 'kind': 'Service',
                        'metadata': {'name': app, 'namespace': namespace},
                        'spec': {'selector': {'app': app},
                                 'ports': [{'name': 'http', 'port': 8080, 'targetPort': 8080}]}})
    for app in ('mesh-client', 'plain-client'):
        pod = ops.deploy(namespace, app, hostname, ['sleep', '14400'])
        if app == 'plain-client':
            pod['spec']['template']['metadata']['labels']['sidecar.istio.io/inject'] = 'false'
        objects.append(pod)
    ops.apply(*objects)
    for name in (*BODY, 'mesh-client', 'plain-client'):
        ops.rollout(namespace, f'deploy/{name}', 180)
    wait_baseline(namespace)


def wait_baseline(namespace):
    for attempt in range(10):
        traffic, ready = probes(namespace)
        if ready and traffic == (BODY[TARGET], BODY[TARGET], BODY[SIBLING]):
            return
        if attempt < 9:
            time.sleep(1)
    raise core.EvidenceError(f'Q15 starting state did not converge (sidecars ready={ready}, responses={traffic!r})')


def response(namespace, client, server):
    url = f'http://{server}.{namespace}.svc.cluster.local:8080/'
    return ops.k('-n', namespace, 'exec', f'deploy/{client}', '-c', 'app', '--',
                 'sh', '-c', 'wget -q -T 2 -O- "$1" || printf BLOCKED', 'q15', url,
                 timeout=15).strip()


def probes(namespace):
    sidecars = {'mesh-web': True, 'status-web': True, 'mesh-client': True, 'plain-client': False}
    for app, injected in sidecars.items():
        pod = ops.ready_pod(namespace, app)
        if not pod:
            return (), False
        spec = pod['spec']
        proxies = spec['containers'] + spec.get('initContainers', [])
        if any(c['name'] == 'istio-proxy' for c in proxies) != injected:
            return (), False
    return (response(namespace, 'mesh-client', TARGET),
            response(namespace, 'plain-client', TARGET),
            response(namespace, 'plain-client', SIBLING)), True


def grade(namespace=NAMESPACE):
    expected = policy(namespace)['spec']
    configured = any(p.get('spec') == expected for p in
                     ops.get('peerauthentications.security.istio.io', '-n', namespace)['items'])
    for attempt in range(6):
        traffic, ready = probes(namespace)
        mesh_ok = ready and traffic[0] == BODY[TARGET]
        plain_blocked = ready and traffic[1] == 'BLOCKED'
        sibling_ok = ready and traffic[2] == BODY[SIBLING]
        if not configured or (mesh_ok and plain_blocked and sibling_ok) or attempt == 5:
            break
        time.sleep(0.5)
    return [
        (2, configured, 'STRICT PeerAuthentication selects only mesh-web'),
        (2, configured and mesh_ok and plain_blocked, 'Sidecar client succeeds; plaintext client is blocked'),
        (2, configured and sibling_ok, 'Plaintext access to the sibling remains available'),
    ]


def verify_enforcement(namespace=NAMESPACE):
    expected = policy(namespace)
    ops.apply(expected)
    try:
        if not all(passed for _, passed, _ in grade(namespace)):
            raise core.EvidenceError('Q15 startup probe could not verify scoped STRICT mTLS')
    finally:
        ops.k('-n', namespace, 'delete', 'peerauthentication', expected['metadata']['name'])
    wait_baseline(namespace)


def prepare(hostname):
    install()
    fixture(hostname)
    verify_enforcement()
