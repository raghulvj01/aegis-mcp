"""Read-only AWS checks for literal settings in native Terraform HCL (.tf).

Findings identify resource block starting lines, not evaluated plan addresses.
No initialization, variable/function evaluation, provider defaults, module
resolution, state access, or .tf.json support. Empty results are not assurance.
"""
from pathlib import Path

import hcl2
from lark.exceptions import LarkError


_WORLD = ('0.0.0.0/0', '::/0')
_PUBLIC_ACLS = ('public-read', 'public-read-write', 'authenticated-read')


def _world_ingress(kind, attrs):
    if kind == 'aws_vpc_security_group_ingress_rule':
        return any(attrs.get(key) in _WORLD for key in ('cidr_ipv4', 'cidr_ipv6'))
    if kind == 'aws_security_group_rule' and attrs.get('type') == 'ingress':
        rules = [attrs]
    elif kind == 'aws_security_group':
        rules = attrs.get('ingress', [])
    else:
        return False
    return isinstance(rules, list) and any(
        isinstance(cidrs, list) and any(cidr in _WORLD for cidr in cidrs)
        for rule in rules if isinstance(rule, dict)
        for cidrs in (rule.get('cidr_blocks'), rule.get('ipv6_cidr_blocks'))
    )


def _check_file(path):
    with path.open(encoding='utf-8-sig') as stream:
        try:
            data = hcl2.load(stream, with_meta=True)
        except (LarkError, ValueError) as exc:
            line = getattr(exc, 'line', None)
            location = f'{path}:{line}' if line else str(path)
            raise ValueError(f'Invalid Terraform HCL in {location}') from None

    for block in data.get('resource', []):
        for kind, instances in block.items():
            for name, attrs in instances.items():
                if kind in ('aws_s3_bucket', 'aws_s3_bucket_acl') and attrs.get('acl') in _PUBLIC_ACLS:
                    rule_id = 'TF-S3-PUBLIC-ACL'
                    message = 'Replace the broadly readable canned S3 ACL with a private ACL.'
                elif _world_ingress(kind, attrs):
                    rule_id = 'TF-SG-WORLD-INGRESS'
                    message = 'Confirm ingress from any address is intended or narrow its source CIDR.'
                else:
                    continue
                yield dict(rule_id=rule_id, severity='high', file=str(path), resource=f'{kind}.{name}',
                           line=attrs['__start_line__'], message=message)


def _linked(path):
    return path.is_symlink() or getattr(path, 'is_junction', lambda: False)()


def _files(path):
    for child in sorted(path.iterdir()):
        if _linked(child):
            continue
        if child.is_dir():
            if child.name not in ('.git', '.terraform', '.venv', 'node_modules'):
                yield from _files(child)
        elif child.suffix == '.tf' and child.is_file():
            yield child


def scan_terraform(path: str) -> list[dict]:
    """Scan one .tf file or recursively scan a directory, skipping dependency caches and links."""
    root = Path(path)
    if _linked(root):
        raise ValueError('Terraform scan root must not be a link')
    if root.is_dir():
        return [finding for source in _files(root) for finding in _check_file(source)]
    if not root.exists():
        raise FileNotFoundError(path)
    if root.suffix != '.tf' or not root.is_file():
        raise ValueError('Expected a Terraform directory or .tf file')
    return list(_check_file(root))
