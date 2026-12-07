"""Install and probe the Q8 Traefik fixture on the owned exam cluster."""
import base64
import json
from tempfile import TemporaryDirectory
from pathlib import Path
import time
from urllib.parse import urlsplit

import score as core

NAMESPACE = 'exam-ingress'
CLASS = 'cks-traefik'
HOST = 'exam.cks.local'
BODY = 'cks-ingress-ok'
CONTROLLER = 'q8-traefik'
PROBE = 'q8-probe'
TRAEFIK_IMAGE = 'traefik:v3.8@sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17'
CURL_IMAGE = 'curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40'
CONFIG = """http:
  middlewares:
    redirect-https:
      redirectScheme:
        scheme: https
        permanent: true
"""


def certificates(directory):
    directory.mkdir(mode=0o700)
    ca = directory / 'ca.crt'
    cert, key = directory / 'tls.crt', directory / 'tls.key'
    with TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        ca_key, request = tmp / 'ca.key', tmp / 'tls.csr'
        extensions = tmp / 'leaf.cnf'
        extensions.write_text(f'basicConstraints=critical,CA:FALSE\n'
                              f'keyUsage=critical,digitalSignature,keyEncipherment\n'
                              f'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOST}\n')
        core.command(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                      '-days', '7', '-subj', '/CN=CKS Q8 Local CA', '-keyout', str(ca_key),
                      '-out', str(ca), '-addext', 'basicConstraints=critical,CA:TRUE',
                      '-addext', 'keyUsage=critical,keyCertSign,cRLSign'])
        core.command(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
                      '-subj', f'/CN={HOST}', '-keyout', str(key), '-out', str(request)])
        key.chmod(0o600)
        core.command(['openssl', 'x509', '-req', '-in', str(request), '-CA', str(ca),
                      '-CAkey', str(ca_key), '-CAserial', str(tmp / 'serial'), '-CAcreateserial',
                      '-out', str(cert), '-days', '7', '-extfile', str(extensions)])


def resources(ca, namespace, ingress_class):
    def item(kind, name, api='v1', *, cluster=False, **fields):
        metadata = {'name': name}
        if not cluster:
            metadata['namespace'] = namespace
        return {'apiVersion': api, 'kind': kind, 'metadata': metadata, **fields}

    api = 'rbac.authorization.k8s.io/v1'
    subject = {'kind': 'ServiceAccount', 'name': CONTROLLER, 'namespace': namespace}
    role_group = 'rbac.authorization.k8s.io'
    read = ['get', 'list', 'watch']
    cluster_role = f'{namespace}-q8-traefik'
    args = [
        '--providers.kubernetesingress=true',
        f'--providers.kubernetesingress.namespaces={namespace}',
        f'--providers.kubernetesingress.ingressclass={ingress_class}',
        '--providers.file.filename=/etc/q8/dynamic.yaml',
        '--entrypoints.web.address=:8000',
        '--entrypoints.websecure.address=:8443',
        '--entrypoints.websecure.http.tls=true',
        '--entrypoints.health.address=:8082',
        '--ping=true', '--ping.entrypoint=health',
        '--global.checknewversion=false', '--global.sendanonymoususage=false',
    ]
    return [
        item('IngressClass', ingress_class, 'networking.k8s.io/v1', cluster=True,
             spec={'controller': 'traefik.io/ingress-controller'}),
        item('ServiceAccount', CONTROLLER),
        item('Role', CONTROLLER, api, rules=[
            {'apiGroups': [''], 'resources': ['services', 'secrets'], 'verbs': read},
            {'apiGroups': ['discovery.k8s.io'], 'resources': ['endpointslices'], 'verbs': read},
            {'apiGroups': ['networking.k8s.io'], 'resources': ['ingresses'], 'verbs': read},
            {'apiGroups': ['networking.k8s.io'], 'resources': ['ingresses/status'], 'verbs': ['update']},
        ]),
        item('RoleBinding', CONTROLLER, api, subjects=[subject],
             roleRef={'apiGroup': role_group, 'kind': 'Role', 'name': CONTROLLER}),
        item('ClusterRole', cluster_role, api, cluster=True, rules=[
            {'apiGroups': ['networking.k8s.io'], 'resources': ['ingressclasses'], 'verbs': read},
            {'apiGroups': [''], 'resources': ['nodes'], 'verbs': read},
        ]),
        item('ClusterRoleBinding', cluster_role, api, cluster=True, subjects=[subject],
             roleRef={'apiGroup': role_group, 'kind': 'ClusterRole', 'name': cluster_role}),
        item('ConfigMap', 'q8-ingress-config', data={'dynamic.yaml': CONFIG, 'ca.crt': ca}),
        item('Deployment', CONTROLLER, 'apps/v1', spec={
            'replicas': 1, 'selector': {'matchLabels': {'app': CONTROLLER}},
            'template': {'metadata': {'labels': {'app': CONTROLLER}}, 'spec': {
                'serviceAccountName': CONTROLLER,
                'containers': [{
                    'name': 'traefik', 'image': TRAEFIK_IMAGE, 'args': args,
                    'securityContext': {'runAsUser': 65532, 'allowPrivilegeEscalation': False},
                    'readinessProbe': {'httpGet': {'path': '/ping', 'port': 8082}},
                    'volumeMounts': [{'name': 'config', 'mountPath': '/etc/q8', 'readOnly': True}],
                }],
                'volumes': [{'name': 'config', 'configMap': {'name': 'q8-ingress-config'}}],
            }},
        }),
        item('Service', CONTROLLER, spec={
            'selector': {'app': CONTROLLER},
            'ports': [{'name': 'web', 'port': 80, 'targetPort': 8000},
                      {'name': 'websecure', 'port': 443, 'targetPort': 8443}],
        }),
        item('Pod', PROBE, spec={
            'automountServiceAccountToken': False,
            'containers': [{
                'name': 'curl', 'image': CURL_IMAGE, 'command': ['sleep', '86400'],
                'volumeMounts': [{'name': 'trust', 'mountPath': '/etc/q8', 'readOnly': True}],
            }],
            'volumes': [{'name': 'trust', 'configMap': {'name': 'q8-ingress-config',
                         'items': [{'key': 'ca.crt', 'path': 'ca.crt'}]}}],
        }),
    ]


def prepare(directory, namespace=NAMESPACE, ingress_class=CLASS):
    certificates(directory)
    objects = resources((directory / 'ca.crt').read_text(), namespace, ingress_class)
    core.command(core.KUBECTL + ['apply', '-f', '-'],
                 json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': objects}))
    k = core.KUBECTL + ['-n', namespace]
    core.command(k + ['rollout', 'status', f'deployment/{CONTROLLER}', '--timeout=180s'], timeout_seconds=190)
    core.command(k + ['wait', '--for=condition=Ready', f'pod/{PROBE}', '--timeout=180s'], timeout_seconds=190)
    for attempt in range(10):
        backend = request(namespace, 'http', direct=True)
        controller = request(namespace, 'http')
        if backend[:2] == (200, BODY) and controller[0] == 404:
            return
        if attempt < 9:
            time.sleep(1)
    raise core.EvidenceError(
        f'Q8 starting routes are unavailable or already configured '
        f'(web HTTP {backend[0]}, Traefik HTTP {controller[0]})')


def request(namespace, scheme, *, direct=False, query=''):
    port = 443 if scheme == 'https' else 80
    service = 'web' if direct else CONTROLLER
    connect = f'{HOST}:{port}:{service}.{namespace}.svc:{port}'
    url = f'{scheme}://{HOST}/{query}'
    # A curl failure, including a rejected certificate, is negative evidence.
    # A failure to execute in the probe Pod is an infrastructure error.
    args = ['curl', '--silent', '--noproxy', '*', '--connect-timeout', '2', '--max-time', '4',
            '--cacert', '/etc/q8/ca.crt', '--connect-to', connect,
            '--write-out', '\n%{http_code}\t%{redirect_url}\n', url]
    output = core.command(core.KUBECTL + ['-n', namespace, 'exec', PROBE, '--',
                          'sh', '-c', '"$@" || :', 'q8', *args], timeout_seconds=12)
    body, separator, last = output.rstrip('\n').rpartition('\n')
    status, _, location = last.partition('\t')
    return (int(status), body.strip(), location) if separator and status.isdecimal() else (0, '', '')


def tls_configuration(directory, namespace, ingress_class):
    secrets = core.get('secrets', namespace=namespace)['items']
    valid = {
        secret['metadata']['name'] for secret in secrets
        if secret.get('type') == 'kubernetes.io/tls'
        and all(base64.b64decode(secret.get('data', {}).get(name, '')) == (directory / name).read_bytes()
                for name in ('tls.crt', 'tls.key'))
    }
    for ingress in core.get('ingresses', namespace=namespace)['items']:
        spec = ingress.get('spec', {})
        if spec.get('ingressClassName') != ingress_class:
            continue
        if not any(tls.get('secretName') in valid and HOST in tls.get('hosts', [])
                   for tls in spec.get('tls', [])):
            continue
        for rule in spec.get('rules', []):
            if rule.get('host') != HOST:
                continue
            for path in rule.get('http', {}).get('paths', []):
                service = path.get('backend', {}).get('service', {})
                if (path.get('path') == '/' and path.get('pathType') == 'Prefix'
                        and service.get('name') == 'web' and service.get('port') == {'number': 80}):
                    return True
    return False


def grade(directory, namespace=NAMESPACE, ingress_class=CLASS):
    configured = tls_configuration(directory, namespace, ingress_class)
    for attempt in range(5):
        code, _, location = request(namespace, 'http', query='?q8=verify')
        url = urlsplit(location)
        redirected = (code in (301, 302, 307, 308) and url.scheme == 'https'
                      and url.netloc in (HOST, f'{HOST}:443') and url.path == '/'
                      and url.query == 'q8=verify' and not url.fragment)
        served = request(namespace, 'https')[:2] == (200, BODY)
        if redirected and served:
            break
        if attempt < 4 and configured:
            time.sleep(0.5)
        else:
            break
    return [
        (2, configured, 'Ingress routes to web:80 and uses the supplied TLS certificate and key'),
        (2, redirected, 'Live HTTP redirects to the HTTPS host and preserves the request URL'),
        (2, served, 'Live HTTPS returns the web response with CA and hostname verification'),
    ]
