"""Trusted synthetic functional-test fixture: successful independent test run."""

import unittest


class SuccessFixture(unittest.TestCase):
    def test_addition(self) -> None:
        self.assertEqual(1 + 1, 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
