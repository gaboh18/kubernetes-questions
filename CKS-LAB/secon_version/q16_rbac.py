"""Prove the ServiceAccount's effective permissions with SubjectAccessReviews."""
import json

import score as core

NAMESPACE = 'exam-rbac'
OTHER = 'exam-rbac-other'
ACCOUNT = 'storefront'
MAP = 'storefront-config'
DECOY = 'internal-config'
RULE = {'apiGroups': [''], 'resources': ['configmaps'], 'resourceNames': [MAP], 'verbs': ['get']}


def prepare(namespace=NAMESPACE, other=OTHER):
    objects = [
        {'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': name}}
        for name in (namespace, other)
    ]
    objects.append({'apiVersion': 'v1', 'kind': 'ServiceAccount',
                    'metadata': {'name': ACCOUNT, 'namespace': namespace}})
    for ns, name in ((namespace, MAP), (namespace, DECOY), (other, MAP)):
        objects.append({'apiVersion': 'v1', 'kind': 'ConfigMap',
                        'metadata': {'name': name, 'namespace': ns}, 'data': {'fixture': name}})
    core.command(core.KUBECTL + ['apply', '-f', '-'],
                 json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': objects}))
    if allowed(namespace, 'get', 'configmaps', namespace, MAP):
        raise core.EvidenceError('Q16 ServiceAccount already has access to the target ConfigMap')


def allowed(account_namespace, verb, resource, namespace, name=None):
    spec = {'verb': verb, 'resource': resource, 'namespace': namespace}
    if name:
        spec['name'] = name
    review = {'apiVersion': 'authorization.k8s.io/v1', 'kind': 'SubjectAccessReview',
              'spec': {'user': f'system:serviceaccount:{account_namespace}:{ACCOUNT}',
                       'groups': ['system:serviceaccounts', f'system:serviceaccounts:{account_namespace}',
                                  'system:authenticated'], 'resourceAttributes': spec}}
    result = core.command(core.KUBECTL + ['create', '-o', 'json', '-f', '-'],
                          json.dumps(review))
    status = json.loads(result)['status']
    if status.get('evaluationError'):
        raise core.EvidenceError('Kubernetes could not evaluate Q16 permissions')
    return status.get('allowed') is True


def grade(namespace=NAMESPACE, other=OTHER):
    roles = {role['metadata']['name'] for role in core.get('roles', namespace=namespace)['items']
             if role.get('rules') == [RULE]}
    subject = {'kind': 'ServiceAccount', 'name': ACCOUNT, 'namespace': namespace}
    bound = any(binding['roleRef'].get('kind') == 'Role'
                and binding['roleRef'].get('name') in roles
                and binding.get('subjects') == [subject]
                for binding in core.get('rolebindings', namespace=namespace)['items'])
    can_read = allowed(namespace, 'get', 'configmaps', namespace, MAP)
    forbidden = [
        ('get', 'configmaps', namespace, DECOY), ('get', 'configmaps', other, MAP),
        ('list', 'configmaps', namespace, None), ('watch', 'configmaps', namespace, MAP),
        ('create', 'configmaps', namespace, None), ('update', 'configmaps', namespace, MAP),
        ('patch', 'configmaps', namespace, MAP), ('delete', 'configmaps', namespace, MAP),
        ('deletecollection', 'configmaps', namespace, None),
        ('get', 'secrets', namespace, MAP), ('list', 'secrets', namespace, None),
        ('get', 'pods', namespace, 'any-pod'), ('list', 'pods', namespace, None),
    ]
    restricted = can_read and not any(allowed(namespace, *action) for action in forbidden)
    return [
        (2, bool(roles), 'Role grants only get on the named ConfigMap'),
        (1, bound, 'RoleBinding grants the Role to the storefront ServiceAccount only'),
        (2, restricted, 'API authorizes the target read and denies unrelated access and mutations'),
    ]
