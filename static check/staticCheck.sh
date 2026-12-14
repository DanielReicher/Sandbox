#!/bin/bash

#if a command fails the script will not keep running
set -e

#absorb file to check.
echo "Enter the path of the file to check:"
read filePath

#check if file exists.
if [ ! -f "$filePath" ]; then
    echo "Error: File not found!"
    exit 1
fi

echo "Starting static check..."

#go through file.
for p in (filePath)
do
    if [[ 'grep 'SomeString' $filePath' ]];then
        # Some Actions
    fi
done
