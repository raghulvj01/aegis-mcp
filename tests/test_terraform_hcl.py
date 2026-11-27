import tempfile
import unittest
from pathlib import Path

from tools.security.terraform_hcl import scan_terraform


class TerraformTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def put(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def test_world_ingress_in_nested_module_excludes_egress_and_cache(self):
        self.put('.terraform/modules/cache/main.tf', 'invalid !!!')
        self.put('modules/web/firewall.tf', '''resource "aws_security_group" "web" {
  ingress {
    ipv6_cidr_blocks = ["::/0"]
  }
  egress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group_rule" "office" {
  type = "ingress"
  cidr_blocks = ["10.0.0.0/8"]
}
resource "aws_vpc_security_group_ingress_rule" "public" { cidr_ipv4 = "0.0.0.0/0" }
''')
        findings = scan_terraform(str(self.root))
        self.assertEqual([f['resource'] for f in findings],
                         ['aws_security_group.web', 'aws_vpc_security_group_ingress_rule.public'])
        self.assertTrue(all(f['rule_id'] == 'TF-SG-WORLD-INGRESS' for f in findings))

    def test_parse_failure_names_file_without_disclosing_source(self):
        self.put('broken.tf', 'resource "aws_s3_bucket" "secret-label" {')
        with self.assertRaisesRegex(ValueError, 'broken[.]tf') as error:
            scan_terraform(str(self.root))
        self.assertNotIn('secret-label', str(error.exception))

    def test_public_bucket_acl_is_attributed_to_its_resource(self):
        path = self.put('main.tf', '''# acl = "public-write"
resource "aws_s3_bucket_acl" "website" {
  acl = "public-read"
}
resource "aws_s3_bucket" "logs" { acl = var.logs_acl }
''')
        result, = scan_terraform(str(path))
        self.assertEqual(result['rule_id'], 'TF-S3-PUBLIC-ACL')
        self.assertEqual(result['resource'], 'aws_s3_bucket_acl.website')
        self.assertEqual(result['line'], 2)
        self.assertEqual(Path(result['file']).name, 'main.tf')
