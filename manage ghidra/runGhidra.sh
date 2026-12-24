#!/bin/bash


# set -e - code exits if fails.
set -e

#define basic constants.
GHIDRA_BASE="$HOME/ghidra"

#download the installing folder- where the output files will be saved.
WORK_DIR="/tmp/ghidra_work"
OUTPUT_FILE="$WORK_DIR/decompiled_output.c"
SCRIPT_DIR="$WORK_DIR/scripts"

GHIDRA_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.2.1_build/ghidra_11.2.1_PUBLIC_20241105.zip"
ZIP_FILE="$HOME/Downloads/ghidra.zip"



#if found - jmp to 
ANALYZE_HEADLESS=$(find "$GHIDRA_BASE" -name "analyzeHeadless" -type f 2>/dev/null | head -n 1 || true)

#check if ghidra is already installed: look for file "analyzeHeadless" in ~/ghidra folder.
if [ -z "$ANALYZE_HEADLESS" ]; then
    echo "Ghidra is not installed. Starting installation..."

    #install needed libs and features.
    sudo apt -y update
    sudo apt -y install openjdk-21-jdk wget unzip

    #download ghidra file directly from GitHub.
    echo "Downloading Ghidra..."

    #wget - get zipfile from web.
    wget -O "$ZIP_FILE" "$GHIDRA_URL"

    #unzip ZIP file.
    mkdir -p "$GHIDRA_BASE"
    echo "Extracting Ghidra..."
    unzip -q -o "$ZIP_FILE" -d "$GHIDRA_BASE"

    #delete ZIP file.
    rm -f "$ZIP_FILE"

    #get path of analyzeHeadless after unzipping.
    ANALYZE_HEADLESS=$(find "$GHIDRA_BASE" -name "analyzeHeadless" -type f | head -n 1)

    if [ -z "$ANALYZE_HEADLESS" ]; then
        echo "Error! Couldn't find analyzeHeadless after extraction."
        exit 1
    fi
    echo "Ghidra installed successfully!"
else
    echo "Ghidra is already installed at: $ANALYZE_HEADLESS"
fi

#get a file to decompile from user.
read -rp "Enter the path to the binary file to analyze: " TARGET_FILE
TARGET_FILE="${TARGET_FILE/#\~/$HOME}"

#check if file is valid.
if [ ! -f "$TARGET_FILE" ]; then
    echo "Error! File '$TARGET_FILE' not found."
    exit 1
fi


#script in java that tells ghidra to decompile all functions in file and save output.
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/project" "$SCRIPT_DIR"

cat << 'EOF' > "$SCRIPT_DIR/ExportDecomp.java"
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.FileWriter;
import java.io.PrintWriter;

public class ExportDecomp extends GhidraScript {
    @Override
    public void run() throws Exception {
        String outPath = getScriptArgs()[0];
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        try (PrintWriter writer = new PrintWriter(new FileWriter(outPath))) {
            FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);
            while (funcs.hasNext() && !monitor.isCancelled()) {
                Function func = funcs.next();
                DecompileResults res = decomp.decompileFunction(func, 30, monitor);
                if (res.decompileCompleted()) {
                    writer.println("// --- Function: " + func.getName() + " ---");
                    writer.println(res.getDecompiledFunction().getC());
                    writer.println();
                }
            }
        }
        decomp.dispose();
    }
}
EOF

# שלב 7: הרצת Ghidra במצב Headless על הקובץ שהמשתמש הזין.
# -import מייבא ומנתח את הקובץ.
# -scriptPath מצביע על התיקייה שבה שמנו את ExportDecomp.java.
# -postScript מריץ את הסקריפט ומעביר לו את נתיב קובץ הפלט.
# -deleteProject מוחק את הפרויקט הזמני בסיום כדי לא לתפוס מקום בדיסק.
echo "Analyzing '$TARGET_FILE'... (this may take a moment)"
"$ANALYZE_HEADLESS" "$WORK_DIR/project" "TempProject" \
    -import "$TARGET_FILE" \
    -scriptPath "$SCRIPT_DIR" \
    -postScript ExportDecomp.java "$OUTPUT_FILE" \
    -deleteProject \
    > /dev/null 2>&1

# שלב 8: הצגת הפלט למשתמש.
if [ -f "$OUTPUT_FILE" ]; then
    echo "=========================================="
    echo "Decompiled output saved to: $OUTPUT_FILE"
    echo "=========================================="
    cat "$OUTPUT_FILE"
else
    echo "Error: Analysis failed or no output was generated."
    exit 1
fi