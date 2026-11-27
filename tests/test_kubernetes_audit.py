import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from tools.kubernetes.audit import k8s_security_audit


def listed(*items):
    return json.dumps({'items': items})


class KubernetesAuditTests(unittest.TestCase):
    @patch('subprocess.check_output')
    def test_detects_host_namespaces_and_privilege_across_container_types(self, run):
        spec = {key: True for key in ('hostNetwork', 'hostPID', 'hostIPC')}
        for key in ('containers', 'initContainers', 'ephemeralContainers'):
            spec[key] = [{'name': key, 'securityContext': {'privileged': True}}, {'name': 'safe'}]
        run.side_effect = [listed({'metadata': {'name': 'app', 'namespace': 'team'}, 'spec': spec}), listed(), listed()]
        findings = k8s_security_audit('team')
        self.assertCountEqual([f['type'] for f in findings], ['hostNetwork', 'hostPID', 'hostIPC'] + ['privileged_container'] * 3)
        for key in ('containers', 'initContainers', 'ephemeralContainers'):
            self.assertTrue(any(f"'{key}'" in f['message'] for f in findings))
        self.assertTrue(all(f['resource'] == 'Pod/team/app' for f in findings))

    @patch('subprocess.check_output')
    def test_partial_results_identify_failed_collections_without_stdout(self, run):
        run.side_effect = [FileNotFoundError('kubectl'), listed({'spec': {'type': 'NodePort'}}), '{}']
        with redirect_stdout(io.StringIO()) as stdout:
            findings = k8s_security_audit()
        self.assertCountEqual([f['resource'] for f in findings if f['type'] == 'audit_incomplete'],
                              ['pods', 'clusterrolebindings'])
        self.assertIn('exposed_nodeport', [f['type'] for f in findings])
        self.assertEqual(stdout.getvalue(), '')
