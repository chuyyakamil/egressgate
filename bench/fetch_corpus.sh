#!/bin/sh
# usage: fetch_corpus.sh <dest>
# Checks out the benign corpus at the commits used in BENCHMARK.md.
set -eu
dest=$1
mkdir -p "$dest"
while read -r repo sha; do
  dir="$dest/$(echo "$repo" | tr / _)"
  git init -q "$dir"
  git -C "$dir" fetch -q --depth 1 "https://github.com/$repo" "$sha"
  git -C "$dir" checkout -q FETCH_HEAD
done <<LIST
anthropics/skills 719bc4d770751e89b8937629f83a2f87bcdef070
modelcontextprotocol/servers 27190e142ff46b7795382ebdb54bff916d751726
obra/superpowers 522986dabe61efd8bee711a6ffe30df679cf6195
openai/skills 49f948faa9258a0c61caceaf225e179651397431
trailofbits/skills c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5
vercel-labs/agent-skills 18e8440f8e9eebe072fe1617bf19af957e942a97
LIST
