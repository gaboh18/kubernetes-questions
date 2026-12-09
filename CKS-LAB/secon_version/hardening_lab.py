"""Live seccomp and CIS checks, with a portable AppArmor configuration exercise."""
import base64
import json
from pathlib import Path
import re
import shlex
import subprocess
from tempfile import TemporaryDirectory

import score as core

NS = 'exam-kernel'
NODE = 'cks-lab'
PROFILE = 'cks-deny-uname.json'
PROFILE_DIR = '/var/lib/kubelet/seccomp'
APPARMOR = 'cks-deny-write'
FILES = '/opt/cks-lab/kernel'
CIS = '/opt/cks-lab/cis'
MANIFEST = CIS + '/kube-apiserver.yaml'
IMAGE = 'aquasec/kube-bench:v0.17.0@sha256:6ec44f70a156bc2b622a421c6848b280bfd514fd28ae198d8e78ea1c943984ea'
CIS_COMMAND = f'cd {CIS}; kube-bench run --benchmark cis-1.10 --targets master --check 1.1.1,1.1.2'
PROBE = 'if [ "$(uname -s 2>/dev/null)" = Linux ]; then echo allowed; else echo blocked; fi; exec sleep 86400'


def node(script, timeout=45):
    return core.command(core.PREFIX + ['ssh', '--', 'sudo sh -ec ' + shlex.quote(script)],
                        timeout_seconds=timeout).replace('\r\n', '\n')


def write(path, content):
    data = base64.b64encode(content.encode()).decode()
    node(f'printf %s {data} | base64 -d > {shlex.quote(path)}')


def apply(obj):
    core.command(core.KUBECTL + ['apply', '-f', '-'], json.dumps(obj))


def workload(name, *, replicas, apparmor=False, seccomp=False):
    context = {}
    if apparmor:
        context['appArmorProfile'] = {'type': 'Localhost', 'localhostProfile': APPARMOR}
    if seccomp:
        context['seccompProfile'] = {'type': 'Localhost', 'localhostProfile': PROFILE}
    return {
        'apiVersion': 'apps/v1', 'kind': 'Deployment',
        'metadata': {'name': name, 'namespace': NS},
        'spec': {
            'replicas': replicas, 'selector': {'matchLabels': {'app': name}},
            'template': {'metadata': {'labels': {'app': name}}, 'spec': {
                'nodeSelector': {'kubernetes.io/hostname': NODE},
                'containers': [{'name': 'app', 'image': 'busybox:1.37',
                                'command': ['sh', '-c', PROBE if name == 'syscall-probe' else 'sleep 86400'],
                                'securityContext': context}],
            }},
        },
    }


def wait_probe():
    core.command(core.KUBECTL + ['-n', NS, 'rollout', 'status', 'deploy/syscall-probe',
                                 '--timeout=120s'], timeout_seconds=130)


def logs():
    ready = [pod for pod in core.get('pods', namespace=NS)['items']
             if pod['metadata'].get('labels', {}).get('app') == 'syscall-probe'
             and not pod['metadata'].get('deletionTimestamp') and core.ready(pod)]
    if len(ready) != 1:
        return ''
    return core.command(core.KUBECTL + ['-n', NS, 'logs', ready[0]['metadata']['name']]).strip()


def prepare_kernel():
    node(f'install -d {FILES} {PROFILE_DIR}')
    write(f'{FILES}/{PROFILE}', json.dumps({
        'defaultAction': 'SCMP_ACT_ALLOW',
        'syscalls': [{'names': ['uname'], 'action': 'SCMP_ACT_ERRNO'}],
    }) + '\n')
    write(f'{FILES}/{APPARMOR}', f'#include <tunables/global>\n\nprofile {APPARMOR} {{\n'
          '  #include <abstractions/base>\n  file,\n  deny /tmp/** w,\n}\n')
    apply({'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': NS}})
    apply(workload('file-writer', replicas=0))
    node(f'install -m 0644 {FILES}/{PROFILE} {PROFILE_DIR}/{PROFILE}')
    try:
        apply(workload('syscall-probe', replicas=1, seccomp=True))
        wait_probe()
        observed = logs()
        if observed != 'blocked':
            raise core.EvidenceError(f'The local seccomp profile did not block the probe syscall: {observed!r}')
        apply(workload('syscall-probe', replicas=1))
        wait_probe()
        observed = logs()
        if observed != 'allowed':
            raise core.EvidenceError(f'The seccomp starter workload did not permit the probe syscall: {observed!r}')
    finally:
        node(f'rm -f {PROFILE_DIR}/{PROFILE}')


def install_bench():
    core.command(['docker', 'pull', IMAGE], timeout_seconds=240)
    with TemporaryDirectory() as work:
        bundle = Path(work) / 'cks-kube-bench.tar'
        try:
            with bundle.open('wb') as output:
                subprocess.run([
                    'docker', 'run', '--rm', '--pull=never', '--network=none', '--entrypoint', 'tar',
                    IMAGE, '-c', '-C', '/', 'usr/local/bin/kube-bench',
                    'opt/kube-bench/cfg/config.yaml', 'opt/kube-bench/cfg/cis-1.10',
                ], stdout=output, stderr=subprocess.PIPE, check=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as error:
            raise core.EvidenceError('Could not extract the official kube-bench binary and controls.') from error
        core.command(core.PREFIX + ['cp', str(bundle), NODE + ':/tmp/cks-kube-bench.tar'], timeout_seconds=90)
    node(f'''
install -d {CIS}/cfg
tar -xf /tmp/cks-kube-bench.tar -C / usr/local/bin/kube-bench
tar -xf /tmp/cks-kube-bench.tar -C {CIS}/cfg --strip-components=3 opt/kube-bench/cfg
rm /tmp/cks-kube-bench.tar
sed -i 's|/etc/kubernetes/manifests/kube-apiserver.yaml|{MANIFEST}|g' {CIS}/cfg/config.yaml
install -m 0644 -o 65534 -g 65534 /etc/kubernetes/manifests/kube-apiserver.yaml {MANIFEST}
''')


def outcomes(report):
    plain = re.sub(r'\x1b\[[0-9;]*m', '', report)
    return {check: result for result, check in re.findall(
        r'^\[(PASS|FAIL|WARN|INFO)\]\s+(1\.1\.[12])\s', plain, re.M)}


def prepare():
    prepare_kernel()
    install_bench()
    if outcomes(node(CIS_COMMAND)) != {'1.1.1': 'FAIL', '1.1.2': 'FAIL'}:
        raise core.EvidenceError('The staged CIS manifest did not fail both expected kube-bench checks.')


def selected(deployment, key):
    spec = deployment['spec']['template']['spec']
    return spec['containers'][0].get('securityContext', {}).get(
        key, spec.get('securityContext', {}).get(key))


def grade_kernel():
    syscall = core.get('deployment', 'syscall-probe', NS)
    writer = core.get('deployment', 'file-writer', NS)
    profile = selected(syscall, 'seccompProfile') == {'type': 'Localhost', 'localhostProfile': PROFILE}
    installed = node(f'if test -f {PROFILE_DIR}/{PROFILE}; then cmp -s {FILES}/{PROFILE} '
                     f'{PROFILE_DIR}/{PROFILE} && echo yes || :; fi').strip() == 'yes'
    healthy = (syscall['status'].get('observedGeneration') == syscall['metadata']['generation']
               and syscall['spec']['replicas'] == 1 and syscall['status'].get('availableReplicas') == 1)
    probe = syscall['spec']['template']['spec']['containers'][0]
    enforced = (profile and installed and healthy and probe.get('image') == 'busybox:1.37'
                and probe.get('command') == ['sh', '-c', PROBE] and not probe.get('args') and logs() == 'blocked')
    apparmor = (writer['spec']['replicas'] == 0 and selected(writer, 'appArmorProfile') ==
                {'type': 'Localhost', 'localhostProfile': APPARMOR})
    return [(1, installed and profile, 'Supplied seccomp profile installed and selected'),
            (2, enforced, 'Ready workload blocks uname with the custom profile'),
            (1, apparmor, 'AppArmor Localhost profile selected in the unscheduled template')]


def grade_cis():
    current = outcomes(node(CIS_COMMAND))
    def report(name):
        return outcomes(node(f'if test -f {CIS}/{name}.txt; then cat {CIS}/{name}.txt; fi'))
    return [(1, report('before') == {'1.1.1': 'FAIL', '1.1.2': 'FAIL'}, 'Saved baseline reports both CIS failures'),
            (1, current == {'1.1.1': 'PASS', '1.1.2': 'PASS'}, 'Live CIS rerun passes file permissions and ownership'),
            (1, report('after') == current == {'1.1.1': 'PASS', '1.1.2': 'PASS'}, 'Saved post-remediation report passes both checks')]
