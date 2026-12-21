"""Trusted synthetic functional-test fixture: exceeds the output bound."""

if __name__ == "__main__":
    chunk = "EOS-WP02-OUTPUT-" + ("x" * 1024)
    for _ in range(256):
        print(chunk)
