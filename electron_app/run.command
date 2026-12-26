#!/bin/zsh
# Mở app Zalo Key Capture (Electron)
cd "$(dirname "$0")"
unset ELECTRON_RUN_AS_NODE
export PATH="$PWD/node/bin:$PATH"
if [ ! -f "dist/index.html" ] && grep -q '"build"' package.json 2>/dev/null; then
  npm run build
fi
exec ./node_modules/.bin/electron .
