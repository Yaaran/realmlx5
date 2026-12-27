#!/usr/bin/env python3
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
args=parser.parse_args()
if not shutil.which('cmake'):
    sys.exit('CMake is needed (for example: brew install cmake).')
if not (ROOT/'build'/'CMakeCache.txt').exists():
    generator=['-G','Ninja'] if shutil.which('ninja') else []
    subprocess.run(['cmake','-S',str(ROOT),'-B',str(ROOT/'build'),*generator],check=True)
target=['--target','check'] if args.mode=='test' else []
sys.exit(subprocess.run(['cmake','--build',str(ROOT/'build'),*target]).returncode)
