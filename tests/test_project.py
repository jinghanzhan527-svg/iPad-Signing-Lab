"""Structural checks and synthetic IPA fixtures; not Swift execution."""
from pathlib import Path
import re, plistlib, zipfile, tempfile, unittest
from datetime import datetime
ROOT = Path(__file__).resolve().parents[1]

class StructureTests(unittest.TestCase):
    def test_project_sources(self):
        p = (ROOT/'SigningLab.xcodeproj/project.pbxproj').read_text()
        for f in (ROOT/'SigningLab').glob('*.swift'):
            self.assertIn('path = '+f.name, p)
        self.assertEqual(p.count('MARKETING_VERSION = 0.0.2;'), 2)
        self.assertIn('kind = exactVersion; version = 0.9.20;',p)
        self.assertIn('packageProductDependencies',p)
        self.assertIn('packageReferences',p)
        ids = re.findall(r'^\s+([0-9A-F]{24}) = \{isa',p,re.M)
        self.assertEqual(len(ids),len(set(ids)))
        self.assertTrue(set(re.findall(r'\b[0-9A-F]{24}\b',p)) <= set(ids))
    def test_workflow_triggers(self):
        s = (ROOT/'.github/workflows/device-probe.yml').read_text()
        self.assertIn('workflow_dispatch:', s)
        self.assertIn('push:', s)
        self.assertIn('branches: [main]',s)
        self.assertIn('SigningLab-v0.0.2-UNSIGNED.ipa',s)
    def test_synthetic_fixtures(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'fixture.ipa'
            with zipfile.ZipFile(p,'w',zipfile.ZIP_DEFLATED) as z:
                z.writestr('Payload/Probe.app/Info.plist',plistlib.dumps(dict(CFBundleIdentifier='dev.example.fixture',CFBundleExecutable='Probe',CFBundleShortVersionString='1.0',MinimumOSVersion='17.0')))
                z.writestr('Payload/Probe.app/Probe',b'not an executable')
                z.writestr('Payload/Probe.app/_CodeSignature/CodeResources',b'not a signature')
            with zipfile.ZipFile(p) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(plistlib.loads(z.read('Payload/Probe.app/Info.plist'))['CFBundleIdentifier'],'dev.example.fixture')
                self.assertNotIn('Payload/Probe.app/embedded.mobileprovision',z.namelist())
if __name__ == '__main__': unittest.main()
