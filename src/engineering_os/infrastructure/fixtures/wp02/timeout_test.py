"""Trusted synthetic functional-test fixture: exceeds the wall-clock limit."""

import time


if __name__ == "__main__":
    time.sleep(30)
    print("TIMEOUT_FIXTURE_COMPLETED")
