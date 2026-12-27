#!/usr/bin/env bash
# Compiles the harmless test samples and the menu of the manual session into samples/built.
# Never run the results on this PC.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
command -v mcs >/dev/null || { echo "mcs is missing: sudo apt install mono-mcs libmono-system-management4.0-cil" >&2; exit 1; }
mkdir -p built
for source in source/*_*.cs; do
    mcs -nologo -optimize -r:System.Management.dll -out:"built/$(basename "$source" .cs).exe" "$source" source/Lab.cs
done
mcs -nologo -optimize -target:winexe -r:System.Windows.Forms.dll -r:System.Drawing.dll -out:built/manual_test.exe manual/manual_test.cs source/Lab.cs
echo "PASSED: $(ls built/*.exe | wc -l) programs in samples/built"
