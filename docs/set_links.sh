#!/bin/bash
# Fills in your GitHub user and YouTube links.
#   ./docs/set_links.sh <github-user> [links.txt]
# links.txt: one line per video, "01 https://youtu.be/xxxx" (videos not listed keep the placeholder)
cd "$(dirname "$0")/.." || exit 1
[ -n "$1" ] || { echo "usage: $0 <github-user> [links.txt]"; exit 1; }
sed -i "s/YOUR_GITHUB_USER/$1/g" README.md docs/youtube_descriptions.txt
if [ -n "$2" ]; then
    while read -r n url; do
        [ -n "$n" ] && sed -i "s#(VIDEO_$n)#($url)#" README.md
    done < "$2"
fi
grep -c "VIDEO_[0-9]" README.md | xargs echo "video links still empty:"
