#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fails when a kext imports a kernel symbol that none of its declared libraries exports.
usage: kpicheck.py KEXT [KDK]      exit 0: every import is exported; 1: some are not; 2: the check could not be made
Libraries are the OSBundleLibraries of the kext's Info.plist, looked up in the KDK's System/Library/Extensions
(and System.kext/PlugIns for com.apple.kpi.*). Weak imports may be missing and are only listed."""
import glob, os, plistlib, re, subprocess, sys

def die(text):
    print('kpicheck: ' + text, file=sys.stderr); sys.exit(2)

def info(kext):
    for p in ('Contents/Info.plist', 'Info.plist'):
        try:
            with open(os.path.join(kext, p), 'rb') as f: return plistlib.load(f)
        except FileNotFoundError: pass
        except Exception: return None
    return None

def nm(path, *flags):
    r = subprocess.run(['xcrun', 'nm', '-arch', 'arm64e', *flags, path], capture_output=True, text=True)
    return r.stdout.splitlines() if r.returncode == 0 else []

if len(sys.argv) not in (2, 3): die(__doc__)
kext = sys.argv[1].rstrip('/')
kdks = sorted(glob.glob('/Library/Developer/KDKs/*.kdk'), key=os.path.getmtime)
kdk = sys.argv[2] if len(sys.argv) == 3 else (kdks[-1] if kdks else die('no KDK installed'))
root = os.path.join(kdk, 'System/Library/Extensions')
own = info(kext) or die('no Info.plist in ' + kext)
binary = os.path.join(kext, 'Contents/MacOS', own['CFBundleExecutable'])
imports, weak = set(), set()
for line in nm(binary, '-m', '-u'):
    m = re.search(r'\(undefined\)\s+(weak )?external\s+(\S+)', line)
    if m: (weak if m[1] else imports).add(m[2])
if not imports: die('no imports read from ' + binary)
wanted = set(own.get('OSBundleLibraries', {})) | set(own.get('OSBundleLibraries_arm64e', {}))
libraries = {}
for pattern in ('*.kext', '*.kext/Contents/PlugIns/*.kext', 'System.kext/PlugIns/*.kext'):
    for path in glob.glob(os.path.join(root, pattern)):
        p = info(path)
        if p and p.get('CFBundleIdentifier'): libraries.setdefault(p['CFBundleIdentifier'], (path, p))

def exports(ident):
    path, p = libraries[ident]; name = p.get('CFBundleExecutable'); out = set()
    for f in ([os.path.join(path, 'Contents/MacOS', name), os.path.join(path, name)] if name else []):
        if not os.path.isfile(f): continue
        # A KPI kext lists its exports as undefined or indirect symbols; an ordinary one defines them.
        kpi = ident.startswith('com.apple.kpi.')
        for line in nm(f):
            w = line.split()
            if kpi: out.update(x for x in w if x.startswith('_'))
            elif len(w) == 3 and w[1] in 'TDSBCA': out.add(w[2])
    return out

table = {}
for ident in sorted(wanted):
    if ident not in libraries: print('kpicheck: %s is not in the KDK, its symbols count as missing' % ident); continue
    table[ident] = exports(ident)
    if not table[ident]: print('kpicheck: no exports read for %s' % ident)
have = set().union(*table.values()) if table else set()
# Reserved virtual slots of a superclass: only the vtable names them, and the kext linker fills those entries from
# the superclass as it is in the running system, so a slot that has since been given a method is not an error.
slot = re.compile(r'__ZN(\d+)(\w+?)\d+_RESERVED\w+?\d+Ev$')
classes = {m[1] for s in have for m in [re.match(r'__ZN(\d+\w+?)9metaClassE$', s)] if m}
def reserved(s):
    m = slot.match(s)
    return bool(m) and m[1] + m[2] in classes
padding = sorted(s for s in imports - have if reserved(s))
missing = sorted(imports - have - set(padding))
if missing:
    print('%d of %d imports are exported by no declared library:' % (len(missing), len(imports)))
    everywhere = {i: exports(i) for i in libraries if i.startswith('com.apple.kpi.') and i not in table}
    for s in missing: print('  %s   %s' % (s, ', '.join(i for i, e in everywhere.items() if s in e) or 'in no KPI list'))
if padding: print('%d reserved virtual slots, filled by the kext linker: %s' % (len(padding), ', '.join(sorted({slot.match(s)[2] for s in padding}))))
for s in sorted(weak - have): print('  weak, may be missing: ' + s)
print('kpicheck: %s: %d imports, %d missing, against %s' % ('FAILED' if missing else 'ok', len(imports), len(missing), os.path.basename(kdk)))
sys.exit(1 if missing else 0)
