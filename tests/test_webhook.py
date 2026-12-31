import unittest
from webhook import Inbox, signature, verify


class WebhookTests(unittest.TestCase):
    def test_valid_and_tampered(self):
        sig = signature(b"secret", 100, b"hello")
        self.assertTrue(verify(b"secret", 100, b"hello", sig, now=101))
        self.assertFalse(verify(b"secret", 100, b"changed", sig, now=101))

    def test_expired(self):
        sig = signature(b"secret", 100, b"hello")
        self.assertFalse(verify(b"secret", 100, b"hello", sig, now=401))

    def test_deduplication(self):
        inbox = Inbox()
        sig = signature(b"secret", 100, b"hello")
        self.assertTrue(inbox.accept("a", b"secret", 100, b"hello", sig, now=101))
        self.assertFalse(inbox.accept("a", b"secret", 100, b"hello", sig, now=102))
        self.assertFalse(inbox.accept("b", b"secret", 100, b"hello", sig, now=102))


if __name__ == "__main__":
    unittest.main()
