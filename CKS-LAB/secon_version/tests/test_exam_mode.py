"""Regression cases for the 16-task mock; no cluster/network side effects."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "secon_version"))
import exam_mode as exam
import test_simulator


def spec(uid=30000):
    return {'containers': [{'name': 'app', 'image': 'busybox:1.37', 'securityContext': {
        'runAsUser': uid, 'readOnlyRootFilesystem': True, 'privileged': False,
        'allowPrivilegeEscalation': False}}]}


def ready_pod(name='probe', namespace='exam-allowed', app='api'):
    return {'metadata': {'name': name, 'namespace': namespace, 'labels': {'app': app}},
            'spec': spec(), 'status': {'podIP': '10.1.2.3', 'phase': 'Running',
                'conditions': [{'type': 'Ready', 'status': 'True'}]}}


class ExamGradingTests(unittest.TestCase):
    def test_weights_and_automatic_ceiling(self):
        self.assertEqual(len(exam.TITLES), 16)
        self.assertEqual(sum(exam.WEIGHTS), 100)
        self.assertEqual(sum(exam.WEIGHTS[q - 1] for q in exam.LIVE) + 3, 47)
        self.assertEqual(sum(exam.WEIGHTS[q - 1] for q in exam.CONFIG_TASKS), 25)

    def test_hardening_rejects_init_container_escape(self):
        s = spec(); self.assertTrue(exam.secure_containers(s, 30000))
        s['initContainers'] = [{'name': 'init', 'securityContext': {'privileged': True}}]
        self.assertFalse(exam.secure_containers(s, 30000))

    def test_pod_uid_inheritance_and_container_override(self):
        s = spec(); s['securityContext'] = {'runAsUser': 30000}
        del s['containers'][0]['securityContext']['runAsUser']
        self.assertTrue(exam.secure_containers(s, 30000))
        s['containers'][0]['securityContext']['runAsUser'] = 0
        self.assertFalse(exam.secure_containers(s, 30000))

    def test_restricted_requires_all_constraints(self):
        s = spec(65535); c = s['containers'][0]['securityContext']
        c.update(runAsNonRoot=True, capabilities={'drop': ['ALL']}, seccompProfile={'type': 'RuntimeDefault'})
        self.assertTrue(exam.secure_containers(s, restricted=True))
        for key in ('runAsNonRoot', 'capabilities', 'seccompProfile', 'allowPrivilegeEscalation'):
            bad = deepcopy(s); del bad['containers'][0]['securityContext'][key]
            self.assertFalse(exam.secure_containers(bad, restricted=True), key)

    def test_final_stage_nobody_is_not_comment_or_previous_stage(self):
        self.assertTrue(exam.check_build('FROM busybox\nUSER nobody\n', spec(65535)))
        for text in ('FROM busybox\n# USER nobody', 'FROM busybox\nUSER nobody\nUSER root', 'FROM busybox\nUSER nobody\nFROM busybox'):
            self.assertFalse(exam.check_build(text, spec(65535)))

    def test_running_root_mount_must_really_be_readonly(self):
        d = {'spec': {'template': {'spec': spec()}}}
        p = ready_pod()
        with patch.object(exam, 'running_deployment', return_value=d), patch.object(exam, 'pods', return_value=[p]), patch.object(exam, 'exec_text', side_effect=['30000', 'ro,relatime']):
            self.assertTrue(exam.check_hardened('x', 'ns', 30000))
        with patch.object(exam, 'running_deployment', return_value=d), patch.object(exam, 'pods', return_value=[p]), patch.object(exam, 'exec_text', side_effect=['30000', 'rw,relatime']):
            self.assertFalse(exam.check_hardened('x', 'ns', 30000))

    def test_network_needs_positive_and_both_negative_sources(self):
        policy = {'spec': {'podSelector': {}, 'policyTypes': ['Ingress']}}
        with patch.object(exam.core, 'get', return_value=policy), patch.object(exam, 'network_probe', side_effect=[True, False, False, True]):
            self.assertTrue(exam.check_network())
        for results in ([False], [True, True], [True, False, True], [True, False, False, False]):
            with patch.object(exam.core, 'get', return_value=policy), patch.object(exam, 'network_probe', side_effect=results):
                self.assertFalse(exam.check_network())

    def test_q8_scores_redirect_target_and_trusted_response_independently(self):
        q8 = exam.q8_ingress
        for location, https, points in (
            ('https://exam.cks.local/?q8=verify', (200, q8.BODY, ''), 6),
            ('https://exam.cks.local/?q8=verify', (0, '', ''), 4),
            ('https://example.net/?q8=verify', (200, q8.BODY, ''), 4),
            ('https://exam.cks.local/', (200, q8.BODY, ''), 4),
            ('https://exam.cks.local/?q8=verify', (200, 'wrong body', ''), 4),
        ):
            with (self.subTest(location=location, https=https),
                  patch.object(q8, 'tls_configuration', return_value=True),
                  patch.object(q8.time, 'sleep'),
                  patch.object(q8, 'request', side_effect=lambda ns, scheme, **kw:
                               (301, '', location) if scheme == 'http' else https)):
                checks = q8.grade(Path('unused'))
                self.assertEqual(sum(value for value, passed, _ in checks if passed), points)

    def test_ingress_exercise_rejects_egress_isolation(self):
        default_deny = {'spec': {'podSelector': {}, 'policyTypes': ['Ingress']}}
        egress_deny = {'spec': {'podSelector': {}, 'policyTypes': ['Egress']}}
        with patch.object(exam.core, 'get', side_effect=[default_deny, {'items': [default_deny, egress_deny]}]):
            self.assertFalse(exam.check_network())

    def test_failed_exec_is_not_denied_network_traffic(self):
        with patch.object(exam.core, 'get', return_value=ready_pod()), patch.object(exam, 'pods', return_value=[ready_pod()]), patch.object(exam, 'exec_text', side_effect=exam.core.EvidenceError('unavailable')):
            with self.assertRaises(exam.core.EvidenceError):
                exam.network_probe('exam-denied')
        with patch.object(exam.core, 'get', return_value={}), patch.object(exam, 'pods', return_value=[]):
            with self.assertRaises(exam.core.EvidenceError):
                exam.network_probe('exam-denied')

    def test_tls_secret_without_original_mount_does_not_pass(self):
        d = {'spec': {'template': {'spec': {'containers': [{'name': 'app'}]}}}}
        with patch.object(exam.core, 'get', return_value={}), patch.object(exam.core, 'check_tls', return_value=True), patch.object(exam, 'running_deployment', return_value=d):
            self.assertFalse(exam.check_tls())

    def test_token_requires_readonly_mount_and_both_automount_settings(self):
        sa = {'automountServiceAccountToken': False}
        p = ready_pod(); p['spec'].update(serviceAccountName='app-sa', automountServiceAccountToken=False,
            volumes=[{'name': 'token', 'projected': {'sources': [{'serviceAccountToken': {'path': 'token', 'audience': 'cks-lab', 'expirationSeconds': 3600}}]}}])
        p['spec']['containers'][0].update(image='busybox:1.37', command=['sleep', '86400'])
        p['spec']['containers'][0]['volumeMounts'] = [{'name': 'token', 'mountPath': '/var/run/secrets/tokens', 'readOnly': True}]
        with patch.object(exam.core, 'get', side_effect=[sa, p]):
            self.assertTrue(exam.check_token())
        changed = deepcopy(p)
        changed['spec']['containers'][0]['command'] = ['sleep', '9999']
        with patch.object(exam.core, 'get', side_effect=[sa, changed]):
            self.assertFalse(exam.check_token())
        p['spec']['containers'][0]['volumeMounts'][0]['readOnly'] = False
        with patch.object(exam.core, 'get', side_effect=[sa, p]):
            self.assertFalse(exam.check_token())

    def test_spdx_package_investigation_rejects_filename_only(self):
        with self.assertRaises(ValueError): exam.package_names('{}')
        doc = {'spdxVersion': 'SPDX-2.3', 'SPDXID': 'SPDXRef-DOCUMENT', 'dataLicense': 'CC0-1.0', 'documentNamespace': 'https://example.test/doc', 'packages': [{'name': 'libcrypto3'}]}
        self.assertEqual(exam.package_names(json.dumps(doc)), {'libcrypto3'})

    def test_supply_requires_correct_analysis_both_reports_and_survivor(self):
        expected = {
            'removed': 'cobalt',
            'candidates': {'amber': 'busybox:1.37', 'cobalt': 'alpine:3.19.1'},
            'sbom_packages': {'busybox:1.37': ['busybox', '/tmp/cks-q3-image.tar'],
                              'alpine:3.19.1': ['libcrypto3', '/tmp/cks-q3-image.tar']},
        }
        with tempfile.TemporaryDirectory() as tmp, patch.object(exam, 'FILES', Path(tmp)):
            f = Path(tmp)
            (f / 'findings.json').write_text(json.dumps({'container': 'cobalt', 'image': 'alpine:3.19.1', 'package': 'libcrypto3'}))
            for name, package in [('amber', 'busybox'), ('cobalt', 'libcrypto3')]:
                (f / f'{name}.spdx').write_text(json.dumps({'spdxVersion': 'SPDX-2.3', 'SPDXID': 'SPDXRef-DOCUMENT', 'dataLicense': 'CC0-1.0', 'documentNamespace': 'https://example.test/' + name, 'packages': [{'name': package}, {'name': expected['candidates'][name]}]}))
            d = {'spec': {'template': {'spec': {'containers': [{'name': 'amber', 'image': 'busybox:1.37'}]}}}}
            with patch.object(exam, 'running_deployment', return_value=d): self.assertTrue(exam.check_supply(expected))
            with patch.object(exam, 'running_deployment', return_value=None): self.assertFalse(exam.check_supply(expected))
            (f / 'findings.json').write_text('{}')
            self.assertFalse(exam.check_supply(expected))

    def test_immutability_requires_original_survivor_and_deleted_offenders(self):
        contexts = [{'readOnlyRootFilesystem': True}, {'readOnlyRootFilesystem': False}, {},
                    {'privileged': True, 'readOnlyRootFilesystem': True}]
        pods = exam.immutability_pods('exam-immutable', contexts)
        safe, *offenders = pods
        for index, pod in enumerate(pods):
            pod['metadata']['uid'] = str(index)
            pod['status'] = {'phase': 'Running', 'conditions': [{'type': 'Ready', 'status': 'True'}]}
        expected = {'survivor': {'name': safe['metadata']['name'], 'uid': '0'},
                    'offenders': [pod['metadata']['name'] for pod in offenders]}
        for remaining, points in ((pods, 3), ([safe, offenders[0]], 5), ([safe], 6), ([], 3)):
            with self.subTest(points=points), patch.object(exam.core, 'get', return_value={'items': remaining}):
                self.assertEqual(sum(value for value, passed, _ in exam.grade_immutability(expected) if passed), points)
        recreated = deepcopy(safe)
        recreated['metadata']['uid'] = 'replacement'
        with patch.object(exam.core, 'get', return_value={'items': [recreated]}):
            self.assertEqual(sum(value for value, passed, _ in exam.grade_immutability(expected) if passed), 3)

    def test_runtime_containment_must_preserve_other_services(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(exam, 'FILES', Path(tmp)):
            f = Path(tmp)
            (f / 'incident.json').write_text(json.dumps({'namespace': 'exam-runtime', 'pod': 'ledger-pod', 'deployment': 'ledger'}))
            (f / 'runtime-events.jsonl').write_text(json.dumps({'output_fields': {'fd.name': '/dev/mem', 'k8s.pod.name': 'ledger-pod'}}))
            def get(kind, name, ns):
                return {'spec': {'replicas': 0 if name == 'ledger' else 1}, 'status': {'replicas': 0 if name == 'ledger' else 1}}
            with patch.object(exam.core, 'get', side_effect=get), patch.object(exam, 'running_deployment', return_value={'healthy': True}):
                self.assertTrue(exam.check_runtime({'culprit': 'ledger'}))
            with patch.object(exam.core, 'get', side_effect=get), patch.object(exam, 'running_deployment', return_value=None):
                self.assertFalse(exam.check_runtime({'culprit': 'ledger'}))

    def test_q4_awards_independent_containment_and_falco_credit(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / 'setup-complete').touch()
            (state / 'exam-expected.json').write_text('{"scenario_revision": 3}')
            (state / 'falco_rules.local.yaml').write_text('candidate rule')
            with (patch.object(exam, 'STATE', state), patch.object(exam, 'FILES', state),
                  patch.object(exam, 'check_owner'), patch.object(exam, 'check_runtime') as runtime,
                  patch.object(exam.q4_falco, 'alerts_for') as probe):
                for contained, opens, control_alert, points in (
                    (True, (True, False), False, 3),
                    (False, (True, True), False, 4),
                    (True, (True, True), False, 7),
                    (True, (True, True), True, 3),
                ):
                    with self.subTest(points=points), redirect_stdout(io.StringIO()) as output:
                        runtime.return_value = contained
                        probe.return_value = [{
                            'rule': 'candidate', 'priority': 'Warning',
                            'output_fields': {'fd.name': path, 'fd.num': 3,
                                              'evt.is_open_read': read, 'evt.is_open_write': not read},
                        } for path, read in [
                            *[(exam.q4_falco.TARGET, read) for read, enabled in zip((True, False), opens) if enabled],
                            *([(exam.q4_falco.CONTROL, True)] if control_alert else []),
                        ]]
                        self.assertEqual(exam.score_exam(4), 0)
                        self.assertIn(f'earned {points}/7; auto 7, manual 0', output.getvalue())
                        probe.assert_called_with('candidate rule')

    def test_auxiliary_tasks_grade_only_new_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / 'setup-complete').touch()
            with (patch.object(exam, 'STATE', state), patch.object(exam, 'check_owner'),
                  patch.object(exam.ops_lab, 'grade') as grade):
                for question, weight in ((10, 7), (13, 5), (14, 6)):
                    with self.subTest(question=question):
                        grade.return_value = [(weight, True, 'live proof')]
                        with redirect_stdout(io.StringIO()) as older:
                            (state / 'exam-expected.json').write_text('{"scenario_revision": 8}')
                            self.assertEqual(exam.score_exam(question), 0)
                        self.assertIn(f'auto 0, manual {weight}', older.getvalue())
                        grade.assert_not_called()
                        with redirect_stdout(io.StringIO()) as current:
                            (state / 'exam-expected.json').write_text('{"scenario_revision": 9}')
                            self.assertEqual(exam.score_exam(question), 0)
                        self.assertIn(f'earned {weight}/{weight}; auto {weight}, manual 0', current.getvalue())
                        grade.assert_called_once_with(question)
                        grade.reset_mock()

    def test_revision_10_replaces_only_the_two_legacy_configuration_tasks(self):
        for question, grader_name, weight in ((15, 'q15_istio', 6), (16, 'q16_rbac', 5)):
            with self.subTest(question=question), tempfile.TemporaryDirectory() as tmp:
                state = Path(tmp)
                (state / 'setup-complete').touch()
                module = getattr(exam, grader_name)
                with (patch.object(exam, 'STATE', state), patch.object(exam, 'check_owner'),
                      patch.object(exam.ops_lab, 'active'),
                      patch.object(module, 'grade', return_value=[(weight, True, 'live proof')]) as live,
                      patch.object(exam.ConfigGrader, 'grade') as copied):
                    copied.return_value.passed = True
                    copied.return_value.checks = []
                    (state / 'exam-expected.json').write_text('{"scenario_revision": 9}')
                    with redirect_stdout(io.StringIO()) as older:
                        self.assertEqual(exam.score_exam(question), 0)
                    self.assertIn('PASS CONFIG', older.getvalue())
                    live.assert_not_called()
                    copied.reset_mock()
                    (state / 'exam-expected.json').write_text('{"scenario_revision": 10}')
                    with redirect_stdout(io.StringIO()) as current:
                        self.assertEqual(exam.score_exam(question), 0)
                    self.assertIn(f'earned {weight}/{weight}; auto {weight}, manual 0', current.getvalue())
                    self.assertIn('live proof', current.getvalue())
                    copied.assert_not_called()

    def test_perfect_automatic_results_cannot_claim_full_exam_score(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(exam, 'STATE', Path(tmp)):
            state = Path(tmp); (state / 'setup-complete').touch(); (state / 'exam-expected.json').write_text('{}')
            output = io.StringIO()
            with patch.object(exam, 'check_owner'), patch.object(exam.ConfigGrader, 'grade', return_value=type('Result', (), {'passed': True, 'checks': [('Required configuration', True)]})()), patch.object(exam, 'check_tls', return_value=True), patch.object(exam, 'check_hardened', return_value=True), patch.object(exam, 'check_build', return_value=True), patch.object(exam, 'check_runtime', return_value=True), patch.object(exam, 'check_network', return_value=True), patch.object(exam, 'check_token', return_value=True), patch.object(exam, 'check_supply', return_value=True), patch.object(exam.core, 'get', return_value={'spec': {'template': {'spec': {}}}, 'metadata': {'labels': {'pod-security.kubernetes.io/enforce': 'restricted'}}}), patch.object(Path, 'read_text', return_value='{}'), redirect_stdout(output):
                self.assertEqual(exam.score_exam(), 0)
            self.assertIn('72/100', output.getvalue())
            self.assertEqual(output.getvalue().count('MANUAL'), 4)

    def test_cis_report_reads_colored_and_plain_check_results(self):
        report = '\x1b[32m[PASS] \x1b[0m1.1.1 Mode\n[FAIL] 1.1.2 Owner\n'
        self.assertEqual(exam.hardening_lab.outcomes(report), {'1.1.1': 'PASS', '1.1.2': 'FAIL'})
        self.assertEqual(exam.hardening_lab.outcomes('2 checks PASS'), {})

    def test_setup_has_intentionally_broken_workloads_and_working_network_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            state, files = Path(tmp), Path(tmp) / 'exam'
            objects, commands = [], []
            with patch.object(exam, 'STATE', state), patch.object(exam, 'FILES', files), patch.object(exam, 'check_owner'), patch.object(exam.q4_falco, 'prepare'), patch.object(exam.q8_ingress, 'prepare'), patch.object(exam.ops_lab, 'prepare'), patch.object(exam.hardening_lab, 'prepare'), patch.object(exam.admission_artifacts, 'prepare_admission'), patch.object(exam.admission_artifacts, 'prepare_artifacts', return_value={}), patch.object(exam.q16_rbac, 'prepare'), patch.object(exam.q3_image, 'prepare', return_value={}), patch.object(exam.q3_image, 'native_docker_image', side_effect=lambda image, *flags: 'alpine' if image.startswith('alpine:') else 'debian'), patch.object(exam, 'package_names', side_effect=lambda text: {'libcrypto3'} if text == 'alpine' else {'base-files'}), patch.object(exam, 'prepare_immutability', return_value={}), patch.object(exam, 'prepare_component_fixtures', return_value={'components': True}), patch.object(exam, 'verify_starting_workloads', return_value={'workloads': True}), patch.object(exam, 'apply', side_effect=objects.append), patch.object(exam.core, 'command', side_effect=lambda args, *a, **kw: commands.append(args) or ''), patch.object(exam, 'network_probe', return_value=True) as probe:
                exam.setup()
            deployments = {o['metadata']['name']: o for o in objects if o['kind'] == 'Deployment'}
            tls = deployments['certificate-reader']['spec']['template']['spec']
            self.assertEqual(tls['volumes'][0]['secret']['secretName'], 'site-tls')
            self.assertTrue(deployments['locked-app']['spec']['template']['spec']['containers'][0]['securityContext']['privileged'])
            self.assertTrue(all(exam.verify_workload_faults(objects, include_build=False, include_immutable=False).values()))
            self.assertEqual(json.loads((state / 'exam-expected.json').read_text())['scenario_revision'], 13)
            self.assertEqual(probe.call_count, 3)
            self.assertEqual((files / 'falco_rules.local.yaml').read_text(), exam.q4_falco.NGINX_STARTER)
            self.assertEqual(len(json.loads((state / 'exam-expected.json').read_text())['candidates']), 2)
            self.assertFalse(any(o['kind'] == 'Secret' for o in objects))
            waits = [' '.join(a) for a in commands if 'wait' in a]
            self.assertFalse(any('-n exam-tls ' in a or '-n exam-restricted ' in a for a in waits))


class ExamLifecycleTests(unittest.TestCase):
    setUp = test_simulator.LifecycleTests.setUp
    run_lab = test_simulator.LifecycleTests.run_lab
    def test_exam_start_requests_two_nodes_and_no_timer_on_failed_baseline(self):
        import shutil
        (self.root / 'secon_version').mkdir()
        for name in ('exam_mode.py', 'scenario_fixtures.py', 'config_grading.py', 'q3_image.py', 'q4_falco.py', 'q8_ingress.py', 'ops_lab.py', 'q15_istio.py', 'q16_rbac.py'):
            shutil.copy2(ROOT / 'secon_version' / name, self.root / 'secon_version' / name)
        shutil.copytree(ROOT / 'secon_version/vendor', self.root / 'secon_version/vendor')
        result = self.run_lab('start', '--exam')
        self.assertNotEqual(result.returncode, 0)  # Fake cluster has no Ready probe endpoints.
        self.assertIn('--nodes=2', self.log.read_text())
        self.assertEqual((self.state / 'mode').read_text().strip(), 'exam')
        self.assertFalse((self.state / 'deadline').exists())

    def test_worker_ssh_rejects_non_lab_node(self):
        (self.state / 'cluster-uid').write_text('owned')
        self.assertNotEqual(self.run_lab('ssh', '--node', 'production').returncode, 0)
        self.assertNotIn('production', self.log.read_text())
        self.assertEqual(self.run_lab('ssh', '--node', 'cks-lab-m02', 'hostname').returncode, 0)
        self.assertIn('ssh --node=cks-lab-m02 -- hostname', self.log.read_text())


if __name__ == '__main__':
    unittest.main()
