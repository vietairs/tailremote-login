"""Checks the folder that the setup unpacks into: its rules, and then the real setup program with a small payload.

  test_setup_folder.py <TailRemote.Setup.exe> <test_setup_folder.exe>

Nothing is installed: the payload is only the test program, which writes a report and ends.
"""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from package_payload import PAYLOAD_RESOURCE, RT_RCDATA, payload

PREFIX = 'TailRemote-setup-'
WINDOWS_TEMP = Path(os.environ['SystemRoot']) / 'Temp'


def embed(setup, data):
    """The same calls as in release.ps1."""
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.BeginUpdateResourceW.restype = wintypes.HANDLE
    kernel.BeginUpdateResourceW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL]
    kernel.UpdateResourceW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, wintypes.WORD,
                                       ctypes.c_char_p, wintypes.DWORD]
    kernel.EndUpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.BOOL]
    update = kernel.BeginUpdateResourceW(str(setup), False)
    if not update or not kernel.UpdateResourceW(update, RT_RCDATA, PAYLOAD_RESOURCE, 0, data, len(data)) \
            or not kernel.EndUpdateResourceW(update, False):
        raise ctypes.WinError(ctypes.get_last_error())


def folders(*places):
    found = set()
    for place in places:
        try:
            found.update(entry for entry in place.iterdir() if entry.name.startswith(PREFIX))
        except PermissionError:  # only an administrator may list the Temp folder of Windows
            pass
    return found


def main(program, child):
    failed = []

    def check(good, what):
        if not good:
            failed.append(what)
            print(f'FAIL: {what}', file=sys.stderr)

    check(subprocess.run([str(child), '--rules'], timeout=60).returncode == 0, 'the rules of the folder')
    with tempfile.TemporaryDirectory(prefix='test-setup-folder-') as name:
        top = Path(name)
        bundle, temp, report = top / 'TailRemote', top / 'temp', top / 'report.txt'
        bundle.mkdir()
        temp.mkdir()
        # A temporary folder that every account of this computer may change.
        subprocess.run(['icacls', str(temp), '/grant', '*S-1-5-32-545:(OI)(CI)M'], check=True, stdout=subprocess.DEVNULL)
        shutil.copyfile(child, bundle / 'TailRemote.exe')
        payload(bundle, top / 'payload.trl2')
        setup = top / 'small setup.exe'
        shutil.copyfile(program, setup)
        embed(setup, (top / 'payload.trl2').read_bytes())
        env = dict(os.environ, TEMP=str(temp), TMP=str(temp), SETUP_FOLDER_REPORT=str(report))

        for arguments in ([], ['/VERYSILENT', '--no-remote-unlock']):
            what = ' '.join(arguments) or 'normal'
            report.unlink(missing_ok=True)
            before = folders(temp, WINDOWS_TEMP)
            # Without a way to unpack, the normal setup shows a message and waits for a person.
            code = subprocess.run([str(setup), *arguments], env=env, timeout=60).returncode
            check(code == 7, f'{what}: ended with {code}')
            if not report.exists():
                check(False, f'{what}: the unpacked program did not run')
                continue
            rows = [line.split('=', 1) for line in report.read_text('utf-8').splitlines()]
            facts, given = dict(rows), [value for key, value in rows if key == 'argument']
            elevated, folder = facts['elevated'] == '1', Path(facts['folder'])
            print(f'{what}: elevated {elevated}, {folder}, {facts["rights"]}')
            check(given[-len(arguments):] == arguments if arguments else '--payload-dir' in given,
                  f'{what}: arguments {given}')
            check(folder.name.startswith(PREFIX), f'{what}: folder {folder}')
            place = WINDOWS_TEMP if elevated else temp
            check(folder.parent.name.lower() == place.name.lower() and (not elevated or folder.parent == WINDOWS_TEMP),
                  f'{what}: folder {folder}')
            allowed = ['SY', 'BA'] + ([] if elevated else [facts['user']])
            control, _, entries = facts['rights'].partition('(')
            check(control.startswith('D:P') and entries == ''.join(f'(A;OICI;FA;;;{who})' for who in allowed)[1:],
                  f'{what}: rights of the folder {facts["rights"]}')
            check(facts['program'].partition('(')[2] == ''.join(f'(A;ID;FA;;;{who})' for who in allowed)[1:],
                  f'{what}: rights of the program {facts["program"]}')
            check(folders(temp, WINDOWS_TEMP) <= before, f'{what}: the folder is still there')
    print(f'test_setup_folder: {len(failed)} failed')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
