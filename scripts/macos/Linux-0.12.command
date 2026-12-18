#!/bin/bash
set -eu
cd "$(dirname "$0")/../.."
exec ./run --012 --legacy
