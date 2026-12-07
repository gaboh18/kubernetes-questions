"""Run the Q4 rule against disposable syscall events using real Falco."""
import hashlib
import json
import re
import subprocess
import uuid

IMAGE = 'falcosecurity/falco:0.45.0@sha256:788f1129c542171813083d4afc61b16730a47dde8c23d9c39370acef996349b6'
TARGET = '/tmp/cks-q4/protected'
CONTROL = '/tmp/cks-q4/control'
CONFIG = """engine:
  kind: modern_ebpf
rules_files: [/tmp/cks-q4-rules.yaml]
json_output: true
syslog_output:
  enabled: false
stdout_output:
  enabled: true
append_output:
  - match:
      source: syscall
    extra_fields: [fd.name, fd.num, evt.is_open_read, evt.is_open_write]
"""
PROBE = f"""set -eu
cat > /tmp/cks-q4-rules.yaml
cat > /tmp/cks-q4-falco.yaml <<'FALCO_CONFIG'
{CONFIG}FALCO_CONFIG
mkdir -p /tmp/cks-q4
touch {TARGET} {CONTROL}
falco -c /tmp/cks-q4-falco.yaml -M 4 &
falco_pid=$!
trap 'kill "$falco_pid" 2>/dev/null || true' EXIT
while kill -0 "$falco_pid" 2>/dev/null; do
    cat {TARGET} {CONTROL} >/dev/null
    : >> {TARGET}
    : >> {CONTROL}
    sleep 0.2
done
wait "$falco_pid"
"""

PROCESS_DIR = '/tmp/cks-q4-target/'
PROCESS_CONTROL = '/tmp/cks-q4-other/'
PROCESS_STARTER = """- rule: Process execution
  desc: Record executions in the designated workload
  condition: evt.type = execve and proc.cwd = /replace-me
  output: "Executed %proc.name"
  priority: WARNING
"""
PROCESS_RULE = PROCESS_STARTER.replace(
    'evt.type = execve and proc.cwd = /replace-me',
    f'evt.type in (execve, execveat) and evt.dir = < and proc.cwd = "{PROCESS_DIR}"',
).replace('Executed %proc.name', '%evt.time,%user.uid,%proc.name')
PROCESS_CONFIG = CONFIG.replace(
    '[fd.name, fd.num, evt.is_open_read, evt.is_open_write]',
    '[proc.cwd, evt.type, evt.dir, proc.name, user.uid]',
)
PROCESS_PROBE = PROBE.split('mkdir -p /tmp/cks-q4')[0].replace(CONFIG, PROCESS_CONFIG) + f"""mkdir -p {PROCESS_DIR} {PROCESS_CONTROL}
falco -c /tmp/cks-q4-falco.yaml -M "$1" &
falco_pid=$!
trap 'kill "$falco_pid" 2>/dev/null || true' EXIT
while kill -0 "$falco_pid" 2>/dev/null; do
    (cd {PROCESS_DIR} && /usr/bin/id >/dev/null && /usr/bin/true)
    (cd {PROCESS_CONTROL} && /usr/bin/id >/dev/null && /usr/bin/true)
    sleep 0.3
done
wait "$falco_pid"
"""

NGINX_IMAGE = 'nginx:1.28-alpine@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236'
NGINX_STARTER = PROCESS_STARTER.replace('proc.cwd = /replace-me', 'container.id = replace-me')
NGINX_RULE = NGINX_STARTER.replace(
    'evt.type = execve and container.id = replace-me',
    'evt.type in (execve, execveat) and container.id in (q4_target_ids)',
).replace('Executed %proc.name', '%evt.time,%user.uid,%proc.name')
NGINX_CONFIG = PROCESS_CONFIG.replace('proc.cwd', 'container.id').replace(', evt.dir', '') + """
plugins:
  - name: container
    library_path: /usr/share/falco/plugins/libcontainer.so
load_plugins: [container]
"""
NGINX_PROBE = PROBE.split('mkdir -p /tmp/cks-q4')[0].replace(CONFIG, NGINX_CONFIG) + """
exec falco -c /tmp/cks-q4-falco.yaml -M "$1"
"""
NGINX_WORKLOAD = """
(
while ! /bin/busybox wget -q -O /dev/null http://127.0.0.1/; do sleep 0.3; done
while :; do
    /usr/sbin/nginx -v 2>/dev/null
    /bin/busybox wget -q -O /dev/null http://127.0.0.1/ || :
    sleep 0.3
done
) &
exec /docker-entrypoint.sh nginx -g 'daemon off;'
"""


class FalcoError(RuntimeError):
    """The rule engine could not complete its test."""


def docker(args, input_data=None, timeout=30):
    try:
        return subprocess.run(['docker', *args], input=input_data, capture_output=True,
                              text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise FalcoError(f'Docker did not complete the Falco command: {error}') from error


def alerts_for(rule, *, processes=False, seconds=4, nginx=False):
    probe = NGINX_PROBE if nginx else PROCESS_PROBE if processes else PROBE
    command = [probe, 'q4-probe', str(seconds)]
    namespaces = ['--pid=host', '--cgroupns=host'] if nginx else []
    name = 'cks-q4-falco-' + uuid.uuid4().hex
    try:
        result = docker([
            'run', '--rm', '--name', name, '--pull=never', '-i', '--network=none', '-e', 'HOST_ROOT=',
            *namespaces, '--cap-add=BPF', '--cap-add=PERFMON', '--cap-add=SYS_RESOURCE',
            '--cap-add=SYS_PTRACE', '--security-opt=seccomp=unconfined',
            '--entrypoint=/bin/sh', IMAGE, '-c', *command,
        ], input_data=rule, timeout=seconds + 30)
    except FalcoError:
        try:
            docker(['rm', '-f', name], timeout=10)
        except FalcoError:
            pass
        raise
    if result.returncode:
        raise FalcoError(result.stderr.strip() or 'Falco exited unsuccessfully.')
    try:
        return [json.loads(line) for line in result.stdout.splitlines() if line.lstrip().startswith("{")]
    except ValueError as error:
        raise FalcoError('Falco did not return valid JSON alerts.') from error


def evidence(alerts):
    read_rules, write_rules = set(), set()
    clean_control = True
    for alert in alerts:
        fields = alert.get('output_fields') or {}
        path = fields.get('fd.name')
        if path == CONTROL:
            clean_control = False
        fd = fields.get('fd.num')
        if (path != TARGET or alert.get('priority', '').upper() != 'WARNING'
                or not isinstance(fd, int) or fd < 0):
            continue
        if str(fields.get('evt.is_open_read')).lower() == 'true':
            read_rules.add(alert['rule'])
        if str(fields.get('evt.is_open_write')).lower() == 'true':
            write_rules.add(alert['rule'])
    return bool(read_rules), bool(write_rules), bool(read_rules & write_rules) and clean_control


def process_capture(rule, seconds, *, nginx=False):
    if nginx:
        target_id, alerts = capture_nginx(rule, seconds)
        scope_field, expected_names = 'container.id', {'nginx', 'busybox'}
    else:
        target_id = PROCESS_DIR
        alerts = alerts_for(rule, processes=True, seconds=seconds)
        scope_field, expected_names = 'proc.cwd', {'id', 'true'}
    rows, matched = [], set()
    clean = True
    for alert in alerts:
        fields = alert.get('output_fields') or {}
        if fields.get(scope_field) != target_id:
            clean = False
            continue
        if fields.get('evt.type') not in ('execve', 'execveat'):
            clean = False
            continue
        if not nginx and fields.get('evt.dir') != '<':
            clean = False
            continue
        name, uid = fields.get('proc.name'), fields.get('user.uid')
        line = alert['output'].partition(f": {alert['priority']} ")[2]
        stamp, separator, identity = line.partition(',')
        if not separator or not re.fullmatch(r'\d{2}:\d{2}:\d{2}(\.\d+)?', stamp) or identity != f'{uid},{name}':
            clean = False
            continue
        matched.add(name)
        rows.append(line)
    return {
        'rule_sha256': hashlib.sha256(rule.encode()).hexdigest(),
        'passed': clean and expected_names <= matched,
        'report': ''.join(row + '\n' for row in rows),
    }


def saved_capture(rule, capture, report):
    same_rule = capture.get('rule_sha256') == hashlib.sha256(rule.encode()).hexdigest()
    rule_ok = same_rule and capture.get('passed') is True
    return rule_ok, rule_ok and capture.get('report') == report and bool(report)


def capture_nginx(rule, seconds):
    suffix = uuid.uuid4().hex
    target_name = f'cks-q4-nginx-target-{suffix}'
    control_name = f'cks-q4-nginx-control-{suffix}'
    containers = []
    try:
        for name in (target_name, control_name):
            containers.append(name)
            result = docker([
                'run', '--detach', '--rm', '--name', name, '--pull=never',
                '--network=none', '--entrypoint=/bin/sh', NGINX_IMAGE, '-c', NGINX_WORKLOAD,
            ])
            if result.returncode:
                raise FalcoError(result.stderr.strip() or 'Could not start the Q4 NGINX container.')
            if name == target_name:
                target_id = result.stdout.strip()[:12]
                if not re.fullmatch(r'[0-9a-f]{12}', target_id):
                    raise FalcoError('Docker did not return the Q4 target container ID.')
        target_list = f'- list: q4_target_ids\n  items: ["{target_id}"]\n'
        return target_id, alerts_for(target_list + rule, seconds=seconds, nginx=True)
    finally:
        if containers:
            docker(['rm', '-f', *containers])


def prepare():
    for image in (IMAGE, NGINX_IMAGE):
        if docker(['image', 'inspect', image]).returncode:
            result = docker(['pull', image], timeout=300)
            if result.returncode:
                raise FalcoError(result.stderr.strip() or f'Could not pull {image}.')
    if not process_capture(NGINX_RULE, 3, nginx=True)['passed']:
        raise FalcoError('The Falco setup probe did not observe the expected NGINX container executions.')
