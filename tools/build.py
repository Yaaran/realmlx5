#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The two commands the guides have always used, now run by CMake.

    python3 tools/build.py test     build and run the offline tests
    python3 tools/build.py native   build the kernel extension, provider, libraries and tools

Neither installs, loads or signs anything. The build is defined in the
CMakeLists.txt files; this only configures build/ once and calls it."""
from pathlib import Path
import argparse
import shutil
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description='Build or offline-test the driver; neither action installs it.')
parser.add_argument('mode',choices=['test','native'])
parser.add_argument('--sriov',action='store_true',help='accepted and ignored: the virtual-function (SR-IOV) code is always built')
parser.add_argument('--debug',action='store_true',help='a debug build: test settings, the raw command to the card, timing and trace readouts; not a shipped build')
parser.add_argument('--no-sriov',action='store_true',help='build without the virtual-function code, to tell a fault apart; not a shipped build')
args=parser.parse_args()
if not shutil.which('cmake'):
    sys.exit('CMake is needed (for example: brew install cmake).')
if not (ROOT/'build'/'CMakeCache.txt').exists():
    generator=['-G','Ninja'] if shutil.which('ninja') else []
    subprocess.run(['cmake','-S',str(ROOT),'-B',str(ROOT/'build'),*generator],check=True)
# The choice is kept in build/: say it each time so a build is what was asked for.
subprocess.run(['cmake','-S',str(ROOT),'-B',str(ROOT/'build'),'-DREALMLX5_SRIOV='+('OFF' if args.no_sriov else 'ON'),'-DREALMLX5_DEBUG='+('ON' if args.debug else 'OFF')],check=True,stdout=subprocess.DEVNULL)
target=['--target','check'] if args.mode=='test' else []
sys.exit(subprocess.run(['cmake','--build',str(ROOT/'build'),*target]).returncode)
