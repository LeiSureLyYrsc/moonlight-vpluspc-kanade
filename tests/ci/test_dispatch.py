"""Workflow dispatch contract. Run with Python 3 and PyYAML."""
from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]


def workflow(name):
    directory = ROOT / '.github/workflows'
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
        self.assertEqual(len(uploads), 1)
        upload = uploads[0]
        self.assertIn(upload, steps)
        index = steps.index(upload)
        self.assertGreater(index, 0)
        self.assertNotIn('if', upload)
        self.assertEqual(upload['with']['name'],
                         'moonlight-vplus-kanade-windows-x64-${{ github.sha }}')
        validation = steps[index - 1]
        self.assertNotIn('if', validation)
        self.assertIn('Package does not contain the portable executable and marker', validation['run'])
        self.assertIn('source_sha = $env:GITHUB_SHA', validation['run'])
        self.assertLessEqual(len(steps[index + 1:]), 1)
        for step in steps[index + 1:]:
            self.assertEqual(step.get('uses'), 'actions/cache/save@v4')
            self.assertNotIn('run', step)
            self.assertEqual(step.get('if'),
                             "(github.event_name == 'push' || inputs.compiler_cache) && "
                             "github.ref == 'refs/heads/master' && "
                             "steps.restore-compiler-cache.outputs.cache-hit != 'true'")
            self.assertEqual(step['with']['path'], '${{ runner.temp }}/moonlight-sccache')

    def test_kanade_portable_build_pins_checked_in_jom(self):
        flag = 'MOONLIGHT_KANADE_PORTABLE_JOM'
        daily = workflow('kanade-validation')
        enabled = [(job, step) for job, config in daily['jobs'].items() for step in config['steps']
                   if flag in step.get('env', {})]
        [(job, build)] = enabled
        self.assertEqual(job, 'windows')
        self.assertEqual(build['shell'], 'cmd')
        self.assertEqual(build['env'][flag], '1')
        self.assertEqual(build['env']['JOM_MAX_CPUS'], '2')
        self.assertIn('set SIGN=\ncall scripts\\build-arch.bat release x64\n'
                      'if errorlevel 1 exit /b %ERRORLEVEL%', build['run'])
        for other in ('build', 'build-win-mac', 'build-translate'):
            self.assertNotIn(flag, (ROOT / '.github/workflows' / f'{other}.yml').read_text(encoding='utf8'))

        script = (ROOT / 'scripts/build-arch.bat').read_text(encoding='utf8')
        pinned, discovery = script.split('where /q jom.exe', 1)
        self.assertIn(f'if "%{flag}%"=="1" if /I "%~1"=="release" '
                      'if /I "%~2"=="x64" if not defined SIGN (', pinned)
        self.assertRegex(pinned, r'if not exist "%~dp0jom\.exe" \(\n[^\n]+\n\s+exit /b 1\n')
        self.assertIn('set JOM_CMD="%~dp0jom.exe" -j2\n    goto Compile', pinned)
        self.assertTrue((ROOT / 'scripts/jom.exe').is_file())
        fallback, compile_step = discovery.split(':Compile\n', 1)
        self.assertIn('set JOM_CMD=nmake.exe', fallback)
        compile_step = compile_step.split('echo Saving PDBs', 1)[0]
        self.assertRegex(compile_step, r'\[Kanade compile/link start\][^\n]+\n'
                         r'!JOM_CMD! %BUILD_CONFIG%\nset "BUILD_RC=!ERRORLEVEL!"\n'
                         r'[^\n]+\[Kanade compile/link end\][^\n]+')
        self.assertIn('exit /b !BUILD_RC!', compile_step)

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
