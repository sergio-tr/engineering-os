"""Independent acceptance tests for pure local OpenCode launch plans."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from scripts.local_opencode_config import build_config
from scripts.local_opencode_launch import build_launch_plan


class LocalOpenCodeLaunchTests(unittest.TestCase):
    root = Path('/home/fixture/workspace')
    home = Path('/home/fixture/private-home')
    binary = Path('/usr/local/bin/opencode')
    model = 'mimo-v2.6:9b-q4_K_M'
    paths = ['scripts/example.py']

    def plan(self, **overrides):
        params = dict(binary=self.binary, workspace=self.root,
                      agent_home=self.home, model=self.model,
                      editable_paths=list(self.paths), prompt='Implement the task.',
                      worktree=self.root, path_env='/usr/local/bin:/usr/bin:/bin')
        params.update(overrides)
        return build_launch_plan(**params)

    def test_exact_argv_and_cwd(self):
        prompt = '--example; $(not a shell command)\nTask'
        plan = self.plan(prompt=prompt)
        self.assertEqual(set(plan), {'argv', 'cwd', 'env'})
        self.assertEqual(plan['argv'], [str(self.binary), 'run', '--format', 'json',
                         '--model', 'ollama/'+self.model, '--', prompt])
        self.assertEqual(plan['cwd'], str(self.root))

    def test_exact_environment(self):
        with patch.dict('os.environ', {'OPENAI_API_KEY': 'fixture-secret',
                                      'OPENCODE_PERMISSION': 'allow'}, clear=False):
            env = self.plan()['env']
        expected = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': str(self.home),
                    **{'XDG_'+key+'_HOME': str(self.home/key.lower())
                       for key in ('CONFIG','DATA','CACHE','STATE')},
                    'OPENCODE_DISABLE_AUTOUPDATE': 'true',
                    'OPENCODE_DISABLE_MODELS_FETCH': 'true',
                    'OPENCODE_DISABLE_PROJECT_CONFIG': 'true',
                    'OPENCODE_DISABLE_AUTOCOMPACT': 'true',
                    'NO_PROXY': '127.0.0.1,localhost'}
        config = json.loads(env.pop('OPENCODE_CONFIG_CONTENT'))
        self.assertEqual(env, expected)
        self.assertEqual(config, build_config(self.model, self.root, self.paths,
                                              worktree=self.root))

    def test_existing_config_builder_is_used(self):
        with patch('scripts.local_opencode_launch.build_config', wraps=build_config) as builder:
            self.plan(worktree=Path('/'))
            builder.assert_called_once_with(self.model, self.root, self.paths,
                                            worktree=Path('/'))

    def test_global_worktree_and_alternate_model(self):
        plan = self.plan(model='qwen3:8b', worktree=Path('/'))
        self.assertEqual(plan['argv'][5], 'ollama/qwen3:8b')
        config = json.loads(plan['env']['OPENCODE_CONFIG_CONTENT'])
        self.assertEqual(config['permission']['edit'],
                         {'*':'deny','home/fixture/workspace/scripts/example.py':'allow'})

    def test_invalid_binary_and_home(self):
        for field in ('binary','agent_home'):
            for bad in (None, '/tmp/agent', Path('relative'), Path('/'),
                        Path('/tmp/../agent'), Path('//tmp/agent')):
                with self.subTest(field=field,bad=bad), self.assertRaises(ValueError):
                    self.plan(**{field:bad})

    def test_home_disjoint(self):
        for bad in (self.root,self.root/'agent',self.root.parent):
            with self.subTest(home=bad), self.assertRaises(ValueError):
                self.plan(agent_home=bad)

    def test_invalid_prompt(self):
        for bad in (None, [], '', '  ', 'a\x00b', 'x'*32769):
            with self.subTest(prompt_type=type(bad)), self.assertRaises(ValueError):
                self.plan(prompt=bad)

    def test_invalid_path_env(self):
        for bad in (None, '', '/bin:', ':/bin', '/bin::/usr/bin', 'bin',
                    '/bin:relative', '/tmp/../bin', '/bin\x00'):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                self.plan(path_env=bad)

    def test_config_rejections_propagate(self):
        for bad in ({'model':'cloud'}, {'editable_paths':['../x.py']},
                    {'worktree':Path('/home')}, {'workspace':Path('relative')}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.plan(**bad)

    def test_fresh_results(self):
        first = self.plan()
        first['argv'].append('changed')
        first['env']['PATH'] = 'changed'
        self.assertEqual(len(self.plan()['argv']),8)
        self.assertNotEqual(self.plan()['env']['PATH'],'changed')

    def test_reject_nul_and_double_root_paths(self):
        for field in ('binary', 'agent_home'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.plan(**{field: Path('/tmp/bad\x00path')})
        for bad in ('//bin:/usr/bin', '/.:/usr/bin', '/:/bin'):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                self.plan(path_env=bad)

    def test_prompt_validation_does_not_echo_input(self):
        marker = 'private-fixture-marker'
        with self.assertRaises(ValueError) as caught:
            self.plan(prompt=marker + '\x00')
        self.assertNotIn(marker, str(caught.exception))


if __name__ == '__main__':
    unittest.main()
