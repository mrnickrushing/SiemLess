#!/bin/sh
# Xcode Cloud, after the clone: build the real iOS project for this Expo app.
# Expo generates ios/ at build time, so the project committed beside this script is a stand-in that lets Xcode Cloud
# find the app and its scheme. Here the real one is generated and the workspace is pointed at it.
set -eu
APP="$CI_PRIMARY_REPOSITORY_PATH/mobile"
LOCK="$CI_PRIMARY_REPOSITORY_PATH/mobile"
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 CI=1 EXPO_NO_TELEMETRY=1
# Node from nodejs.org, checksum-verified: Homebrew's node@22 bottle on Apple's builders is linked against a
# simdjson it doesn't install and aborts on start.
NODE_SUMS=$(curl -fsSL --retry 3 https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt)
NODE_TGZ=$(printf '%s\n' "$NODE_SUMS" | awk '/darwin-arm64\.tar\.gz$/{print $2}')
NODE_VER=${NODE_TGZ#node-}; NODE_VER=${NODE_VER%%-darwin*}
(cd "$TMPDIR" && curl -fsSL --retry 3 -O "https://nodejs.org/dist/$NODE_VER/$NODE_TGZ" && printf '%s\n' "$NODE_SUMS" | grep " $NODE_TGZ\$" | shasum -a 256 -c - && tar xzf "$NODE_TGZ" -C "$HOME")
export PATH="$HOME/${NODE_TGZ%.tar.gz}/bin:$PATH"
command -v pod >/dev/null || brew install cocoapods
node --version; pod --version

cd "$LOCK" && npm ci
# the same hook EAS runs after installing (ZenFinance builds its shared package here)
(cd "$APP" && npm run eas-build-post-install --if-present)
cd "$APP"
# The same public settings the store builds use (eas.json, production profile). Secrets kept only in EAS are NOT here.
if [ -f eas.json ]; then
  EAS_ENV=$(node -e 'const e=((require("./eas.json").build||{}).production||{}).env||{};for(const k in e)console.log("export "+k+"=\x27"+String(e[k]).replace(/\x27/g,"\x27\\\x27\x27")+"\x27")')
  eval "$EAS_ENV"
fi
npx expo prebuild --platform ios --no-install
cd ios
echo "export NODE_BINARY=$(command -v node)" > .xcode.env.local
# Bundling the app's code happens later inside xcodebuild, a separate process that does not see this script's
# variables. React Native's build phases read .xcode.env.local, so the settings go there too.
node -e 'let e={};try{e=((require("../eas.json").build||{}).production||{}).env||{}}catch(_){};const ks=new Set([...Object.keys(e),...Object.keys(process.env).filter(k=>/^(EXPO_PUBLIC_|SENTRY_)/.test(k)&&k!=="SENTRY_AUTH_TOKEN")]);for(const k of ks)if(process.env[k]!==undefined)console.log("export "+k+"=\x27"+process.env[k].replace(/\x27/g,"\x27\\\x27\x27")+"\x27")' >> .xcode.env.local
pod install
grep -q "DEVELOPMENT_TEAM" SiemLess.xcodeproj/project.pbxproj || sed -i '' 's/\(PRODUCT_BUNDLE_IDENTIFIER = [^;]*;\)/\1 DEVELOPMENT_TEAM = PH4AKDQ4Q7;/' SiemLess.xcodeproj/project.pbxproj
# Xcode Cloud's build number on every target, so the app, its extensions and any watch app always match.
if [ -n "${CI_BUILD_NUMBER:-}" ]; then
  sed -i '' "s/CURRENT_PROJECT_VERSION = [^;]*;/CURRENT_PROJECT_VERSION = $CI_BUILD_NUMBER;/" *.xcodeproj/project.pbxproj
  find . -name Info.plist -not -path "./Pods/*" -not -path "./build/*" -exec /usr/libexec/PlistBuddy -c "Set :CFBundleVersion $CI_BUILD_NUMBER" {} \; 2>/dev/null || true
fi

# Point the workspace Xcode Cloud opens at the generated project and its pods.
rm -rf "$APP/xcodecloud/SiemLess.xcodeproj"
cat > "$APP/xcodecloud/SiemLess.xcworkspace/contents.xcworkspacedata" <<WS
<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:../ios/SiemLess.xcodeproj"></FileRef>
   <FileRef location = "group:../ios/Pods/Pods.xcodeproj"></FileRef>
</Workspace>
WS
echo "ready: SiemLess, cloud build $CI_BUILD_NUMBER"
