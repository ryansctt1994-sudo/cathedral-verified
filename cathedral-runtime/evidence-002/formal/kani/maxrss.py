#!/usr/bin/env python3
"""Run a command; print its exit code and the peak RSS (kB) of its process tree to stderr at the end."""
import resource, subprocess, sys
rc = subprocess.call(sys.argv[1:])
print(f"\nMAXRSS_KB {resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss} RC {rc}", file=sys.stderr)
sys.exit(rc)
