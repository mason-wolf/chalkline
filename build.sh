#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
webview/embed.sh
g++ -std=c++20 -O2 *.cpp cli/*.cpp fs/*.cpp registry/*.cpp network/*.cpp process/*.cpp events/*.cpp tasks/*.cpp domain/*.cpp netsim/*.cpp topo/*.cpp webview/*.cpp -pthread -o chalkline
