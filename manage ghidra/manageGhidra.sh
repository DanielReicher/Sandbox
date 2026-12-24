#!/bin/bash

if [ ! -d "$HOME/ghidra" ]; then
	sudo apt -y update

#move to downloads.
cd ~/Downloads

#get info from ghidra.
wget -r -l1 -H -t1 -nd -N -np -A.zip -erobots=off https://www.ghidra-sre.org

#download and check for success.
in=`ls | grep ghidra_`
echo "Computing checksum for $in..."
a=`sha256sum $in`
ver="$(echo $in | cut -d'_' -f2)"
hsh=`echo $a | cut -d' ' -f 1`
hsh_url=https://www.ghidra-sre.org/releaseNotes_$ver.html

#check file integrity.
echo "Getting checksum from $hsh_url"
hsh_web=$(wget $hsh_url -q -O -)
echo $hsh_web
cksm=`echo $hsh_web | awk -F'</*code>' '$2{print $2}'`
echo "Ghidra $ver hash:"
echo $cksm
echo "Checking file integrity."

echo "Comparing checksums."
echo "Downloaded checksum:"
echo $hsh
echo 
#if file is ok - continue.
if [ "$hsh" = "$cksm" ]; then
	echo "File Verified, continuing installation."

#if file is not ok - delete file, and exit program.
else
	echo "File Corrupted. Deleting file and exiting."
	rm ghidra_*
	exit 1
fi

#storage ghidra installation.
mkdir ~/ghidra
unzip $in -d ~/ghidra

cd ~/ghidra
ghi_dir=`ls | grep ghidra_`
cd ~/ghidra/$ghi_dir
sudo apt install -y openjdk-11-jdk openjdk-11-jre-headless
echo 
echo "JDK installed."

#create ghidra alias.
echo "Creating Ghidra alias."
b=`whoami`
echo "alias run_ghidra='/home/$b/ghidra/ghidra_$ver\_PUBLIC/ghidraRun'" >> ~/.bashrc
echo "Alias created:"
echo "run_ghidra"
echo "To run Ghidra as user $b, use the 'run_ghidra' alias."
exec bash
fi

