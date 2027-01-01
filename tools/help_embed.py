#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The realmlx5 tool's command list, tools/realmlx5-help.txt, made into what is built from it: a C header
with the text as a string (realmlx5 help prints it) and the manual page realmlx5(8).

usage: help_embed.py HELP.txt VERSION OUT.h OUT.8"""
import sys


def c_string(text):
    lines = []
    for line in text.splitlines():
        escaped = line.replace('\\', '\\\\').replace('"', '\\"')
        lines.append('    "%s\\n"' % escaped)
    return '\n'.join(lines)


def roff(text):
    # Lines are shown as written: the list is laid out in columns.
    out = []
    for line in text.splitlines():
        line = line.replace('\\', '\\e').replace('-', '\\-')
        if line.startswith('.') or line.startswith("'"):
            line = '\\&' + line
        out.append(line)
    return '\n'.join(out)


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    source, version, header, manual = sys.argv[1:]
    with open(source, encoding='utf-8') as f:
        text = f.read()
    commands, _, notes = text.rpartition('\n\n')
    with open(header, 'w', encoding='utf-8') as f:
        f.write('/* Made by tools/help_embed.py from tools/realmlx5-help.txt: change that file. */\n')
        f.write('static const char realmlx5_help_text[] =\n%s;\n' % c_string(text))
    with open(manual, 'w', encoding='utf-8') as f:
        f.write('.\\" Made by tools/help_embed.py from tools/realmlx5-help.txt: change that file.\n')
        f.write('.TH REALMLX5 8 "" "realmlx5 %s" "System Manager\'s Manual"\n' % version)
        f.write('.SH NAME\nrealmlx5 \\- show and change the ports of a ConnectX card run by the realmlx5 driver\n')
        f.write('.SH SYNOPSIS\n.B realmlx5\n.I command\n.RI [ arguments ]\n')
        f.write('.SH COMMANDS\n.nf\n%s\n.fi\n' % roff(commands))
        f.write('.SH NOTES\n%s\n' % roff(notes.strip()))
        f.write('.SH FILES\n.nf\n/usr/local/bin/realmlx5\n/Library/Extensions/RealMLX5CX5Native.kext\n'
                '/usr/local/lib/rdma/librealmlx5\\-rdmav34.so\n/usr/local/libexec/realmlx5/uninstall.sh\n.fi\n')


if __name__ == '__main__':
    main()
