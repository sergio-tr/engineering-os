"""Trusted synthetic functional-test fixture: intentional functional failure."""

import unittest


class FailFixture(unittest.TestCase):
    def test_intentional_failure(self) -> None:
        self.assertEqual("sandbox", "host")


if __name__ == "__main__":
    unittest.main(verbosity=1)
