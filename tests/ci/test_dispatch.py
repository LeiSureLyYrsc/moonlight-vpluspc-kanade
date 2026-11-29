"""Workflow dispatch contract. Run with Python 3 and PyYAML."""
from pathlib import Path
import unittest

import yaml


def workflow(name):
    directory = Path(__file__).resolve().parents[2] / '.github/workflows'
    return yaml.load((directory / (name + '.yml')).read_text(encoding='utf8'),
                     Loader=yaml.BaseLoader)


class DispatchTests(unittest.TestCase):
    def test_daily(self):
        daily = workflow('kanade-validation')
        push = daily['on']['push']
        self.assertEqual(set(daily['on']), {'push', 'workflow_dispatch'})
        self.assertEqual(push, {'branches': ['master'], 'paths-ignore': ['docs/**', '**/*.md']})
        self.assertEqual(set(daily['jobs']), {'qml', 'windows'})
        self.assertEqual(daily['jobs']['windows']['needs'], 'qml')
        steps = daily['jobs']['windows']['steps']
        uploads = [step for job in daily['jobs'].values() for step in job['steps']
                   if step.get('uses', '').startswith('actions/upload-artifact@')]
        self.assertEqual(uploads, [steps[-1]])
        self.assertEqual(steps[-1]['with']['name'],
                         'moonlight-vplus-kanade-windows-x64-${{ github.sha }}')
        self.assertIn('source_sha = $env:GITHUB_SHA', steps[-2]['run'])

    def test_full_build(self):
        full = workflow('build')
        self.assertEqual(set(full['on']), {'push', 'pull_request', 'release', 'workflow_dispatch'})
        self.assertEqual(full['on']['push'], workflow('kanade-validation')['on']['push'])
        self.assertEqual(full['on']['pull_request'], {'branches': ['master', 'main']})
        for job in ['qml-lint', 'build-windows', 'build-macos', 'build-linux', 'build-steamlink']:
            self.assertEqual(full['jobs'][job]['if'], "needs.version-tests.outputs.native == 'true'")
        self.assertEqual(set(full['jobs']['release']['needs']),
                         set(full['jobs']) - {'release'})

    def test_translation_and_helpers(self):
        push = workflow('build-translate')['on']['push']
        self.assertEqual(set(push['paths']), {'app/languages/*.ts', 'scripts/update_translate.sh',
                                             '.github/workflows/build-translate.yml'})
        for name in ['build-win-mac', 'build-steamlink']:
            self.assertEqual(set(workflow(name)['on']), {'workflow_call', 'workflow_dispatch'})
        self.assertEqual(set(workflow('build-appimage')['on']), {'workflow_call'})
        self.assertEqual(set(workflow('upstream-status')['on']), {'schedule', 'workflow_dispatch'})
