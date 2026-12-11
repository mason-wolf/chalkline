#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
g++ -std=c++20 *.cpp cli/*.cpp fs/*.cpp registry/*.cpp network/*.cpp process/*.cpp events/*.cpp tasks/*.cpp domain/*.cpp -o app
