import pathlib
import subprocess
import tempfile
import unittest

MESSAGE = b"SigningLab v0.0.1 public test message"

class CryptoTests(unittest.TestCase):
    def test_signature_and_negative_checks(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            def run(*args):
                return subprocess.run(["openssl", *args], cwd=root, capture_output=True, check=False)
            for name in ("key", "other"):
                self.assertEqual(run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", name + ".pem").returncode, 0)
                self.assertEqual(run("pkey", "-in", name + ".pem", "-pubout", "-out", name + ".pub").returncode, 0)
            (root / "message").write_bytes(MESSAGE)
            (root / "tampered").write_bytes(MESSAGE + b"!")
            self.assertEqual(run("dgst", "-sha256", "-sign", "key.pem", "-out", "signature", "message").returncode, 0)
            self.assertEqual((root / "signature").stat().st_size, 256)
            self.assertEqual(run("dgst", "-sha256", "-verify", "key.pub", "-signature", "signature", "message").returncode, 0)
            self.assertNotEqual(run("dgst", "-sha256", "-verify", "key.pub", "-signature", "signature", "tampered").returncode, 0)
            self.assertNotEqual(run("dgst", "-sha256", "-verify", "other.pub", "-signature", "signature", "message").returncode, 0)
            result = bytearray((root / "signature").read_bytes())
            result[0] ^= 1
            (root / "damaged").write_bytes(result)
            self.assertNotEqual(run("dgst", "-sha256", "-verify", "key.pub", "-signature", "damaged", "message").returncode, 0)

if __name__ == "__main__":
    unittest.main(verbosity=2)
