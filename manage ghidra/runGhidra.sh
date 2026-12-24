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


#start new for each decompilation- delete tmp work dir, open a new work dir.
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/project" "$SCRIPT_DIR"

#run ghidra - by running analyzeHeadless openning ghidra/ (/ - don't run command yet, thre is more.)
echo "Analyzing '$TARGET_FILE'..."

#running ghidra: create tmp project in path - name it TempProject.
"$ANALYZE_HEADLESS" "$WORK_DIR/project" "TempProject" \

    #first - find funcs, addressses and etc in binary file
    #decompile file to assembly
    #run python script - translate file from assembly to C, amd write output to file.
    #delete tmp project.
    
    -import "$TARGET_FILE" \  #find functions, addresses etc.
    #tells ghidra where to find the python script.
    -scriptPath "$SCRIPT_DIR" \ 
    #after finshing the decompilation of binary file - run script, with output_file as argument.
    -postScript exportDecomp.py "$OUTPUT_FILE" \
    #after finishing - deletes tmp ghidra project.
    -deleteProject \
    #delete all log messages that ghidra makes from terminal.
    > /dev/null 2>&1