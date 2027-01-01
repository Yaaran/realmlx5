#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A rough count of functions in the project's own code that have no comment.

A function counts as commented if a comment sits directly above its
definition, or above (or beside) a declaration of the same name in one of the
project's headers. It is a measure of where to look, not a rule: a table of
one-line functions that implement a documented interface needs no comment
each, and this counts every one of them. Run from the repository root."""
import re
import subprocess
files=subprocess.run(['git','ls-files','driver','tools','validation','lib/devx','lib/dr/src/os','lib/dr/tools'],capture_output=True,text=True).stdout.split()
hdr=[f for f in files if f.endswith(('.h','.hpp'))]
src=[f for f in files if f.endswith(('.c','.cpp'))]
doc=set()  # names declared in a header with a comment just above, or on the same line
for h in hdr:
    L=open(h).read().split('\n')
    for i,l in enumerate(L):
        for m in re.finditer(r'([A-Za-z_~][A-Za-z_0-9]*)\s*\(',l):
            j=i-1
            # walk up over continuation/attribute lines of the same declaration
            prev=L[j].strip() if j>=0 else ''
            if prev.startswith('//') or prev.endswith('*/') or prev.startswith('*') or '//' in l or '/*' in l:
                doc.add(m.group(1))
tot=und=0; rows=[]
for p in src:
    L=open(p).read().split('\n'); i=0; t=u=0
    while i<len(L):
        l=L[i]
        if re.match(r'^[A-Za-z_].*[^;]$',l) and not l.startswith(('namespace','struct','class','enum','union','extern','typedef','using','#','template','static const','const ','constexpr','OS','KMOD')):
            j=i
            while j<len(L) and j<i+8 and not L[j].rstrip().endswith('{') and not L[j].rstrip().endswith(';'): j+=1
            sig=' '.join(L[i:j+1])
            if j<len(L) and L[j].rstrip().endswith('{') and '(' in sig:
                k=j
                while k<len(L) and L[k]!='}': k+=1
                t+=1
                prev=L[i-1].strip() if i else ''
                m=re.search(r'([A-Za-z_~][A-Za-z_0-9]*)\s*\(',sig)
                name=m.group(1) if m else ''
                if not (prev.startswith('//') or prev.endswith('*/') or prev.startswith('*')) and name not in doc and name!='main':
                    u+=1
                i=k
        i+=1
    tot+=t; und+=u; rows.append((u,t,p))
for u,t,p in sorted(rows,reverse=True)[:16]: print(f'{u:4d} of {t:4d}  {p}')
print(f'{und} of {tot} function definitions have no comment at the definition or at a declaration in a header')
