"""Build inputs and local Trivy evidence for Q3."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
from tempfile import NamedTemporaryFile, TemporaryFile

from score import EvidenceError

BASES = {'before': 'alpine:3.24.0', 'after': 'alpine:3.24'}
SBOM_IMAGES = ('alpine:3.24', 'debian:bookworm-slim')
TRIVY = 'aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36'
CACHE = 'source=cks-q3-trivy-db,target=/cache'
TAG = 'cks-q3'
LABEL = 'org.cks-lab.q3-attempt'
APP = '/usr/local/bin/cks-hello'
BUNDLE = '/opt/build-cache.bin'


def docker(args, *, timeout=60, **kwargs):
    try:
        return subprocess.run(['docker', *args], check=False, timeout=timeout, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise EvidenceError(f'Docker did not complete Q3 {args[0]}: {error}') from error


def inspect(image):
    result = docker(['image', 'inspect', '--format', '{{json .}}', image],
                    capture_output=True, text=True)
    return json.loads(result.stdout) if result.returncode == 0 else None


def trivy_image(image_id, *flags):
    # Export an immutable local image without giving the scanner a Docker socket.
    with TemporaryFile() as archive:
        saved = docker(['image', 'save', image_id], stdout=archive, stderr=subprocess.PIPE)
        if saved.returncode:
            raise EvidenceError(saved.stderr.decode(errors='replace').strip() or 'Could not export Q3 image.')
        archive.seek(0)
        result = docker([
            'run', '--rm', '-i', '--pull=never', '--network=none', '--mount', CACHE,
            '--entrypoint', '/bin/sh', TRIVY, '-ec',
            'cat > /tmp/cks-q3-image.tar; exec trivy image --cache-dir /cache '
            '--input /tmp/cks-q3-image.tar --skip-db-update --skip-java-db-update '
            '--offline-scan --no-progress "$@"', 'cks-trivy', *flags,
        ], stdin=archive, capture_output=True, text=True, timeout=120)
    if result.returncode or not result.stdout.strip():
        raise EvidenceError(result.stderr.strip() or 'Trivy produced no Q3 report.')
    return result.stdout


def trivy_scan(image_id):
    return trivy_image(image_id, '--scanners', 'vuln', '--severity', 'HIGH,CRITICAL', '--format', 'table')


def native_trivy(*flags, env=None):
    try:
        result = subprocess.run(
            ['trivy', 'image', *flags], capture_output=True, text=True, timeout=300, env=env,
        )
    except FileNotFoundError as error:
        raise EvidenceError('Install the native Trivy CLI with brew install trivy.') from error
    except (OSError, subprocess.TimeoutExpired) as error:
        raise EvidenceError(f'Trivy did not complete: {error}') from error
    if result.returncode:
        raise EvidenceError(result.stderr.strip() or 'Trivy image scan failed.')
    return result.stdout


def native_docker_image(image, *flags):
    env = os.environ.copy()
    if not env.get('DOCKER_HOST'):
        endpoint = docker(['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'],
                          capture_output=True, text=True)
        if endpoint.returncode == 0 and endpoint.stdout.strip():
            env['DOCKER_HOST'] = endpoint.stdout.strip()
    return native_trivy('--image-src', 'docker', *flags, image, env=env)


def native_scan(image):
    return native_docker_image(image, '--skip-db-update', '--scanners', 'vuln',
                               '--severity', 'HIGH,CRITICAL')


def report_text(report):
    plain = re.sub(r'\x1b\[[0-9;]*m', '', report).strip()
    summary, legend, findings = plain.partition('\nLegend:')
    if not legend or not summary.startswith('Report Summary'):
        return plain
    rows = [tuple(cell.strip() for cell in line.strip('│').split('│'))
            for line in summary.splitlines() if line.startswith('│')]
    if not rows:
        return plain
    # Compare vulnerability results independently of the optional Secrets column.
    if rows[0][-1] == 'Secrets' and all(len(row) == len(rows[0]) for row in rows):
        rows = [row[:-1] for row in rows]
    return '\n'.join('│'.join(row) for row in rows) + legend + findings


def sbom(image):
    if image not in SBOM_IMAGES:
        raise EvidenceError('Supply one of the two Q11 fixture image references.')
    metadata = inspect(image)
    if not metadata:
        raise EvidenceError(f'Q11 image {image} is unavailable locally.')
    return trivy_image(metadata['Id'], '--format', 'spdx-json')


def prepare():
    for image in dict.fromkeys((*BASES.values(), *SBOM_IMAGES, TRIVY)):
        if inspect(image) is None:
            result = docker(['pull', image], capture_output=True, text=True, timeout=300)
            if result.returncode:
                raise EvidenceError(result.stderr.strip() or f'Could not pull {image}.')
    result = docker([
        'run', '--rm', '--pull=never', '--mount', CACHE, TRIVY,
        'image', '--cache-dir', '/cache', '--download-db-only', '--no-progress',
    ], capture_output=True, text=True, timeout=300)
    if result.returncode:
        raise EvidenceError(result.stderr.strip() or 'Could not prepare the Trivy vulnerability database.')
    bases = {phase: inspect(image) for phase, image in BASES.items()}
    native_trivy('--download-db-only', '--no-progress')
    if not native_scan(BASES['before']).strip():
        raise EvidenceError('The native Trivy setup probe produced no report.')
    return {phase: image['RootFS']['Layers'] for phase, image in bases.items()}


def stage(directory, attempt):
    directory.mkdir()
    (directory / '.dockerignore').write_text('*\n!Dockerfile\n!hello.sh\n!build-cache.bin\n')
    (directory / 'Dockerfile').write_text(
        f'FROM {BASES["before"]}\n'
        f'LABEL {LABEL}="{attempt}"\n'
        f'COPY hello.sh {APP}\n'
        f'COPY build-cache.bin {BUNDLE}\n'
        'USER root\n'
        f'CMD ["{APP}"]\n')
    app = directory / 'hello.sh'
    app.write_text('#!/bin/sh\nprintf "cks-q3 uid=%s\\n" "$(id -u)"\n')
    app.chmod(0o755)
    (directory / 'build-cache.bin').write_bytes(secrets.token_bytes(4 * 1024 * 1024))


def tag(phase):
    return f'{TAG}:{phase}'


def scan(directory, phase, attempt):
    image = inspect(tag(phase))
    if not belongs(image, attempt):
        raise EvidenceError(f'Build {tag(phase)} from this attempt’s supplied Dockerfile first.')
    report = trivy_scan(image['Id'])
    with NamedTemporaryFile(mode='w', dir=directory, delete=False) as pending:
        json.dump({'image': image['Id'], 'sha256': digest(report)}, pending)
    Path(pending.name).replace(directory / f'.{phase}-scan.json')
    return report


def digest(report):
    return hashlib.sha256(report.encode()).hexdigest()


def belongs(image, attempt):
    return bool(image and (image['Config'].get('Labels') or {}).get(LABEL) == attempt)


def built(image, attempt, layers, phase):
    if not belongs(image, attempt) or image['RootFS']['Layers'][:len(layers)] != layers:
        return False
    config = image['Config']
    user = config.get('User', '').split(':')[0]
    valid_user = user in ('root', '0') if phase == 'before' else user in ('nobody', '65534')
    if not valid_user or config.get('Cmd') != [APP]:
        return False
    check = f'test {"-f" if phase == "before" else "! -e"} {BUNDLE}; exec {APP}'
    result = docker([
        'run', '--rm', '--pull=never', '--network=none', '--read-only', '--cap-drop=ALL',
        '--security-opt=no-new-privileges', '--entrypoint=/bin/sh', image['Id'], '-ec', check,
    ], capture_output=True, text=True, timeout=15)
    uid = '0' if phase == 'before' else '65534'
    return result.returncode == 0 and result.stdout.strip() == f'cks-q3 uid={uid}'


def saved_report(directory, phase, image, attempt):
    if not belongs(image, attempt):
        return False
    try:
        report = (directory / f'{phase}-scan.txt').read_text()
    except OSError:
        return False
    if not report.strip():
        return False
    # Keep accepting archived attempts that used the original scan runner.
    try:
        evidence = json.loads((directory / f'.{phase}-scan.json').read_text())
    except (OSError, ValueError):
        evidence = None
    if evidence == {'image': image['Id'], 'sha256': digest(report)}:
        return True
    return report_text(report) == report_text(native_scan(tag(phase)))


def grade(directory, expected):
    images = {phase: inspect(tag(phase)) for phase in BASES}
    attempt, layers = expected['attempt'], expected['layers']
    before, after = images['before'], images['after']
    baseline = built(before, attempt, layers['before'], 'before')
    hardened = built(after, attempt, layers['after'], 'after')
    smaller = baseline and hardened and after['Size'] < before['Size']
    checks = [
        (2, baseline, 'Starter image built and runs as root with the supplied cache'),
        (2, hardened, 'Updated Alpine base, non-root runtime and unused cache removed'),
        (1, smaller, 'Rebuilt image is smaller than the baseline'),
    ]
    checks.extend((1, saved_report(directory, phase, images[phase], attempt),
                   f'{phase.capitalize()} HIGH/CRITICAL scan report matches the current image')
                  for phase in BASES)
    return checks
