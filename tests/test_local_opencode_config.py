"""Independent acceptance tests for the local OpenCode configuration builder."""
from pathlib import Path
import unittest
from scripts.local_opencode_config import build_config


class LocalOpenCodeConfigTests(unittest.TestCase):
    root = Path("/home/fixture/engineering-os")
    model = "mimo-v2.6:9b-q4_K_M"
    paths = ["scripts/local_handoff.py", "tests/test_local_handoff.py"]

    def config(self, **overrides):
        params = dict(model=self.model, workspace=self.root,
                      editable_paths=list(self.paths), worktree=self.root)
        params.update(overrides)
        return build_config(**params)

    def test_only_local_provider(self):
        config = self.config()
        self.assertEqual(config["enabled_providers"], ["ollama"])
        self.assertEqual(set(config["provider"]), {"ollama"})
        self.assertEqual(config["model"], "ollama/" + self.model)
        self.assertEqual(config["small_model"], config["model"])
        self.assertIs(config["autoupdate"], False)
        self.assertEqual(config["provider"]["ollama"]["options"],
                         {"baseURL": "http://127.0.0.1:11434/v1"})

    def test_model_capabilities(self):
        for model in (self.model, "qwen3:8b"):
            with self.subTest(model=model):
                provider = self.config(model=model)["provider"]["ollama"]
                self.assertEqual(provider["npm"], "@ai-sdk/openai-compatible")
                self.assertEqual(set(provider["models"]), {model})
                self.assertEqual(provider["models"][model], {
                    "name": model, "reasoning": True, "tool_call": True,
                    "limit": {"context": 16384, "output": 8192}})

    def test_git_relative_permissions(self):
        self.assertEqual(self.config()["permission"]["edit"],
                         {"*": "deny", **dict.fromkeys(self.paths, "allow")})
        self.assertEqual(next(iter(self.config()["permission"]["edit"])), "*")

    def test_global_worktree_permissions(self):
        expected = {(self.root / p).relative_to("/").as_posix(): "allow"
                    for p in self.paths}
        self.assertEqual(self.config(worktree=Path("/"))["permission"]["edit"],
                         {"*": "deny", **expected})

    def test_no_other_permissions(self):
        self.assertEqual(self.config()["permission"], {
            "*": "deny", "read": "allow", "glob": "allow", "grep": "allow",
            "edit": {"*": "deny", **dict.fromkeys(self.paths, "allow")},
            "bash": "deny", "task": "deny", "external_directory": "deny",
            "webfetch": "deny", "websearch": "deny"})

    def test_reject_unapproved_model(self):
        for bad in ("gpt-6", "ollama/qwen3:8b", "mimo:cloud", "", None, []):
            with self.subTest(model=bad), self.assertRaises(ValueError):
                self.config(model=bad)

    def test_reject_invalid_paths(self):
        bad_paths = [[], ["scripts/x.py", "scripts/x.py"], ["../scripts/x.py"],
                     ["scripts/../x.py"], ["scripts/*.py"], ["scripts//x.py"],
                     ["/scripts/x.py"], ["scripts\\x.py"], [".git/config"],
                     ["scripts/x.sh"], [None], "scripts/x.py",
                     [f"scripts/x{i}.py" for i in range(17)]]
        for bad in bad_paths:
            with self.subTest(paths=bad), self.assertRaises(ValueError):
                self.config(editable_paths=bad)

    def test_reject_invalid_roots(self):
        for bad in (Path("relative"), Path("/"), Path("/home/../fixture"),
                    "/home/fixture/engineering-os", None):
            with self.subTest(root=bad), self.assertRaises(ValueError):
                self.config(workspace=bad)
        with self.assertRaises(ValueError):
            self.config(worktree=Path("/home"))

    def test_fresh_independent_configuration(self):
        first = self.config()
        first["permission"]["edit"]["*"] = "allow"
        self.assertEqual(self.config()["permission"]["edit"]["*"], "deny")
        self.assertEqual(self.paths, ["scripts/local_handoff.py", "tests/test_local_handoff.py"])

    def test_reject_nonliteral_workspace_components(self):
        for root in (Path("/home/*/fixture"), Path("/home/a?/fixture"),
                     Path("/home/[ab]/fixture"), Path("/home/a\\b/fixture"),
                     Path("//home/fixture"), Path("/home/a b/fixture")):
            for worktree in (root, Path("/")):
                with self.subTest(root=root, worktree=worktree), self.assertRaises(ValueError):
                    self.config(workspace=root, worktree=worktree)


if __name__ == "__main__":
    unittest.main()
