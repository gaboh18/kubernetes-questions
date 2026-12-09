"""Live image admission tests and SHA-512 artifact verification."""
import base64
import gzip
import hashlib
import json
import secrets
import shlex
import subprocess

import hardening_lab
import score as core

API = 'admissionregistration.k8s.io/v1'
NS = 'exam-admission'
CONTROL = 'exam-admission-control'
POLICY = 'exam-image-tags'
BINDING = POLICY + '-binding'
CANARY = 'admission-canary'
ARTIFACTS = '/opt/cks-lab/artifacts'
NAMES = ('release-amd64.gz', 'release-arm64.gz')


def dry_run(namespace, images, *, update=False, name=CANARY, persist=False):
    containers = [{'name': f'app-{index}', 'image': image} for index, image in enumerate(images)]
    if update:
        args = ['patch', 'deployment', name, '--type=merge',
                '-p', json.dumps({'spec': {'template': {'spec': {'containers': containers}}}})]
        payload = None
    else:
        obj = {
            'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': name},
            'spec': {'replicas': 0, 'selector': {'matchLabels': {'app': name}},
                     'template': {'metadata': {'labels': {'app': name}},
                                  'spec': {'containers': containers}}},
        }
        args = ['create', '-f', '-']
        payload = json.dumps(obj)
    command = [*core.KUBECTL, '-n', namespace, *args]
    if not persist:
        command += ['--dry-run=server']
    try:
        return subprocess.run(command, input=payload, text=True, capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise core.EvidenceError('Admission probe could not reach the API server.') from error


def prepare_admission():
    for ns in (NS, CONTROL):
        hardening_lab.apply({'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': ns}})
    core.command(core.KUBECTL + ['get', 'validatingadmissionpolicies'])
    canary = dry_run(NS, ['busybox:1.37'], persist=True)
    if canary.returncode or dry_run(NS, ['busybox:latest'], name='preflight-image').returncode:
        raise core.EvidenceError('Admission baseline failed before the candidate policy was installed.')


def denied(result):
    return result.returncode != 0 and f"ValidatingAdmissionPolicy '{POLICY}' with binding '{BINDING}'" in result.stderr


def grade_admission():
    policies = core.get('validatingadmissionpolicies')['items']
    bindings = core.get('validatingadmissionpolicybindings')['items']
    policy = next((obj['spec'] for obj in policies if obj['metadata']['name'] == POLICY), {})
    binding = next((obj['spec'] for obj in bindings if obj['metadata']['name'] == BINDING), {})
    if not policy or not binding:
        return [(4, False, 'Create the named ValidatingAdmissionPolicy and binding')]
    fail_closed = policy.get('failurePolicy', 'Fail') == 'Fail'
    binding_ok = binding.get('policyName') == POLICY and binding.get('validationActions') == ['Deny']
    tagged = ['busybox:1.37']
    rejects = all(denied(dry_run(NS, images, name='probe-image')) for images in (
        ['busybox:latest'], ['busybox'], [*tagged, 'busybox:latest']))
    rejects_update = all(denied(dry_run(NS, [image], update=True))
                         for image in ('busybox:latest', 'busybox'))
    allows = all(result.returncode == 0 for result in (
        dry_run(NS, tagged, name='probe-image'),
        dry_run(NS, ['busybox@sha256:' + 'a' * 64], name='probe-image'),
        dry_run(NS, tagged, update=True),
        dry_run(CONTROL, ['busybox:latest'], name='probe-image'),
    ))
    return [(1, fail_closed and binding_ok, 'Named fail-closed policy is bound in Deny mode'),
            (2, rejects and rejects_update, 'Admission denies untagged and latest images on create and update'),
            (1, allows, 'Tagged and digest-pinned images are allowed, and the control namespace is unaffected')]


def sha(data):
    return hashlib.sha512(data).hexdigest()


def prepare_artifacts():
    rejected = secrets.choice(NAMES)
    trusted, delivered = {}, {}
    script = [f'install -d {ARTIFACTS}']
    for name in NAMES:
        contents = gzip.compress(secrets.token_bytes(128), mtime=0)
        trusted[name] = sha(contents)
        raw = contents + b'corrupted\n' if name == rejected else contents
        delivered[name] = sha(raw)
        script.append(f'printf %s {base64.b64encode(raw).decode()} | base64 -d > {ARTIFACTS}/{name}')
    manifest = ''.join(f'{trusted[name]}  {name}\n' for name in NAMES)
    script.append(f'printf %s {shlex.quote(manifest)} > {ARTIFACTS}/SHA512SUMS')
    hardening_lab.node('\n'.join(script))
    baseline = hardening_lab.node(f'cd {ARTIFACTS}; sha512sum -c SHA512SUMS 2>/dev/null || test "$?" -eq 1')
    expected = {name: 'FAILED' if name == rejected else 'OK' for name in NAMES}
    if artifact_report(baseline) != expected:
        raise core.EvidenceError('SHA-512 preflight did not find exactly one altered artifact.')
    return {'rejected': rejected, 'delivered': delivered, 'manifest': sha(manifest.encode())}


def artifact_report(text):
    return dict(line.split(': ', 1) for line in text.splitlines()
                if ': ' in line and line.split(': ', 1)[0] in NAMES)


def grade_artifacts(expected):
    rejected = expected['rejected']
    good = next(name for name in NAMES if name != rejected)
    script = f'''cd {ARTIFACTS}
for file in SHA512SUMS {good} {rejected} quarantine/{rejected} quarantine/{good}; do
    if test -f "$file" && test ! -L "$file"; then sha512sum "$file"; fi
done'''
    digests = {name: digest for digest, name in
               (line.split(None, 1) for line in hardening_lab.node(script).splitlines())}
    report = hardening_lab.node(f'if test -f {ARTIFACTS}/verification.txt; then cat {ARTIFACTS}/verification.txt; fi')
    return [(1, artifact_report(report) == {good: 'OK', rejected: 'FAILED'}, 'Report identifies the valid and altered artifacts'),
            (1, digests.get(good) == expected['delivered'][good]
             and digests.get('SHA512SUMS') == expected['manifest']
             and f'quarantine/{good}' not in digests, 'Good artifact and trusted manifest are preserved'),
            (1, digests.get(f'quarantine/{rejected}') == expected['delivered'][rejected]
             and hardening_lab.node(f'test ! -e {ARTIFACTS}/{rejected} && test ! -L {ARTIFACTS}/{rejected} && echo yes || :').strip() == 'yes',
             'Original altered artifact was moved to quarantine')]
