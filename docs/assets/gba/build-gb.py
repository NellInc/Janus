"""Run with Python 3 beside gb-link.c, a fresh mgba/ source directory
(revision 568c431e0dbd32c1a1ef24230a423d6414178195), and WASI SDK 35 in wasi/.
Requires CMake with the Unix Makefiles generator. Output: gb.wasm.
"""
from pathlib import Path
import shlex
import subprocess
if Path("build-gb").exists():
    raise SystemExit("Use a clean build directory")
subprocess.run(shlex.split(f'cmake -S mgba -B build-gb -DCMAKE_TOOLCHAIN_FILE="{Path.cwd()}/wasi/share/cmake/wasi-sdk-p1.cmake" -DWASI_SDK_PREFIX="{Path.cwd()}/wasi" -DLIBMGBA_ONLY=ON -DM_CORE_GB=ON -DM_CORE_GBA=OFF -DMINIMAL_CORE=ON -DCMAKE_C_FLAGS="-DDISABLE_THREADING -DDISABLE_ANON_MMAP -DMINIMAL_CORE=2 -ffunction-sections -fdata-sections -Wno-error=incompatible-function-pointer-types" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON'), check=True)
import json, concurrent.futures
files=[x['file'] for x in json.load(open("build-gb/compile_commands.json")) if not x['file'].endswith('/thread.c') and 'CMakeFiles/mgba.dir/' in x['command']]
files+=['mgba/src/platform/posix/memory.c']
flags='-O3 -DNDEBUG -std=gnu11 -DM_CORE_GB -DMINIMAL_CORE=2 -DBUILD_STATIC -DDISABLE_THREADING -DDISABLE_ANON_MMAP -DPATH_MAX=4096 -D_GNU_SOURCE -DHAVE_STRDUP -DHAVE_STRNDUP -DHAVE_STRLCPY -DHAVE_VASPRINTF -DHAVE_LOCALE -DHAVE_NEWLOCALE -DHAVE_FREELOCALE -DHAVE_USELOCALE -DHAVE_SETLOCALE -DHAVE_LOCALTIME_R -I mgba/include -I mgba/src -I build-gb/include -ffunction-sections -fdata-sections -fwrapv'.split()
open('build-gb/flags','w').write(' '.join(flags))
def compile(x):
 i,path=x; obj=f'build-gb/core{i}.o'
 subprocess.run(['wasi/bin/clang',*flags,'-c',path,'-o',obj],check=True)
 return obj
with concurrent.futures.ThreadPoolExecutor(5) as pool:
 obj=list(pool.map(compile,enumerate(files)))
subprocess.run(['wasi/bin/llvm-ar','rcs','build-gb/libmgba.a',*obj],check=True)

subprocess.run(["wasi/bin/clang", *flags, "-mexec-model=reactor",
                "-Wl,-z,stack-size=1048576", "-Wl,--max-memory=134217728",
                "-Wl,--strip-all", "gb-link.c", "build-gb/libmgba.a",
                "-o", "gb.wasm"], check=True)
