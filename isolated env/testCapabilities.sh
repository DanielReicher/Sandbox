#!/bin/sh

echo "Checking process capabilities..."

echo "Current process:"
/bin/busybox id

echo "Current capabilities:"
/bin/busybox grep '^Cap' /proc/self/status

echo "Seccomp status:"
/bin/busybox grep '^Seccomp:' /proc/self/status

echo "Checking specific capabilities:"
/bin/busybox grep -E '^(CapPrm|CapEff|CapBnd):' /proc/self/status