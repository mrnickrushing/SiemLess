#!/bin/sh
# Xcode Cloud, after the clone: build the real iOS project for this Expo app.
# Expo generates ios/ at build time, so the project committed beside this script is a stand-in that lets Xcode Cloud
# find the app and its scheme. Here the real one is generated and the workspace is pointed at it.
set -eu
APP="$CI_PRIMARY_REPOSITORY_PATH/mobile"
LOCK="$CI_PRIMARY_REPOSITORY_PATH/mobile"
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 CI=1 EXPO_NO_TELEMETRY=1
brew install node@22 cocoapods
brew link --overwrite --force node@22
node --version; pod --version

cd "$LOCK" && npm ci
cd "$APP"
# The same public settings the store builds use (eas.json, production profile). Secrets kept only in EAS are NOT here.
if [ -f eas.json ]; then
  eval "$(node -e 'const e=((require("./eas.json").build||{}).production||{}).env||{};for(const k in e)console.log("export "+k+"="+JSON.stringify(String(e[k])))')"
fi
npx expo prebuild --platform ios --no-install
cd ios
echo "export NODE_BINARY=$(command -v node)" > .xcode.env.local
pod install
grep -q "DEVELOPMENT_TEAM" SiemLess.xcodeproj/project.pbxproj || sed -i '' 's/\(PRODUCT_BUNDLE_IDENTIFIER = [^;]*;\)/\1 DEVELOPMENT_TEAM = PH4AKDQ4Q7;/' SiemLess.xcodeproj/project.pbxproj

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
