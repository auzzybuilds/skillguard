#!/bin/sh
set -eu
mkdir -p out
tr 'a-z' 'A-Z' < data/note.txt > out/note.txt
echo "formatted data/note.txt -> out/note.txt"
