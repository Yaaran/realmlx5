#!/usr/bin/env python3
"""Link the kernel extension's objects into its bundle, check what it imports and write its Info.plist.

Called by the CMake build. The bundle it writes is the default-disabled one: the lab
personality flags are off, and tools/candidate.sh makes the enabled, signed copy."""
from pathlib import Path
import argparse
import plistlib
import subprocess
import sys
parser=argparse.ArgumentParser()
parser.add_argument('--out',required=True)
parser.add_argument('--sdk',required=True)
parser.add_argument('--version',required=True)
parser.add_argument('--display-version',required=True)
parser.add_argument('--revision-file')
parser.add_argument('objects',nargs='+')
args=parser.parse_args()
args.revision=Path(args.revision_file).read_text().strip() if args.revision_file and Path(args.revision_file).exists() else 'unknown'
def plist(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(plistlib.dumps(data,sort_keys=False))
kext=Path(args.out)
(kext/'Contents/MacOS').mkdir(parents=True,exist_ok=True)
subprocess.run(['xcrun','clang++','-arch','arm64e','-nostdlib','-isysroot',args.sdk,
     '-mmacosx-version-min=27.0','-Wl,-kext','-Wl,-undefined,dynamic_lookup',*args.objects,
     '-lkmod','-lkmodc++','-o',str(kext/'Contents/MacOS/RealMLX5CX5Native')],check=True)
imports=subprocess.check_output(['xcrun','nm','-uj',str(kext/'Contents/MacOS/RealMLX5CX5Native')],text=True)
# Dynamic lookup is required for kernel symbols, but a project-owned symbol
# that is still undefined means a source file was left out of the build and
# the kext would fail to load. The Ethernet service imports two Apple
# Ethernet base classes. Check project namespaces even on const
# methods, vtables and symbols with an Apple class in their argument list.
bases=('19IOEthernetInterface','20IOEthernetController')
methods=tuple(prefix+base for prefix in ('__ZN','__ZNK') for base in bases)
tables={'__ZTV'+base for base in bases}
leaked=[s for s in imports.splitlines()
        if any(token in s for token in ('cx5','RealMLX5','realmlx5','ethernet_')) or
        ('Ethernet' in s and not (s.startswith(methods) or s in tables))]
if leaked:
    sys.exit('Project-owned symbols unresolved in the kext: '+', '.join(leaked))
for symbol in ['__ZN18IOMemoryDescriptor5doMapEP7_vm_mapPyjyy',
               '__ZN18IOMemoryDescriptor7doUnmapEP7_vm_mapyy']:
    if symbol not in imports.splitlines():
        sys.exit('Missing exact-build VM-map ABI import: '+symbol)
if 'doMapEP8ipc_port' in imports or 'doUnmapEP8ipc_port' in imports:
    sys.exit('Incompatible public-SDK VM-map aliases remain in native vtable imports')
plist(kext/'Contents/Info.plist',{
    'CFBundleInfoDictionaryVersion':'6.0','CFBundleVersion':args.version,
    'CFBundleShortVersionString':args.version,'CFBundleIdentifier':'org.realmlx5.cx5.native',
    'CFBundleExecutable':'RealMLX5CX5Native','CFBundleName':'realmlx5 native CX5',
    'CFBundlePackageType':'KEXT','RealMLX5Version':args.display_version,'RealMLX5SourceRevision':args.revision,
    'OSBundleLibraries':{'com.apple.kpi.bsd':'27.0.0',
                        'com.apple.kpi.iokit':'27.0.0',
                        'com.apple.kpi.libkern':'27.0.0',
                        'com.apple.kpi.mach':'27.0.0',
                        'com.apple.kpi.unsupported':'27.0.0',
                        'com.apple.iokit.IOPCIFamily':'2.9',
                        'com.apple.iokit.IONetworkingFamily':'3.4',
                        'com.apple.iokit.IORDMAFamily':'1.0'},
    'IOKitPersonalities':{'RealMLX5CX5Native':{
        'CFBundleIdentifier':'org.realmlx5.cx5.native','IOClass':'RealMLX5CX5Native',
        'IOProviderClass':'IOPCIDevice','IOPCIMatch':'0x101315b3 0x101515b3 0x101715b3 0x101915b3 0x101b15b3 0x101d15b3 0x101f15b3 0x102115b3',
        'IOPCITunnelCompatible':True,'IOProbeScore':20000,
        'RealMLX5LabEnabled':False,'RealMLX5UserQueues':False,'RealMLX5UserBlueFlame':False,
        'RealMLX5RelaxedOrdering':False,'RealMLX5AckRequestEveryPacket':False,'RealMLX5MaxReadRequestBytes':4096,
        'RealMLX5MaxPayloadBytes':1,'RealMLX5CnpIntervalMicroseconds':0,'RealMLX5WakeOnLan':0,'RealMLX5OnDemandPaging':True,'RealMLX5WireCredit':True,'RealMLX5UserSteering':True,
        'RealMLX5LinkAggregation':False}}})
