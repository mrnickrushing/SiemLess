# Updating the iOS app

**More > Updates** in the app shows what is installed and what is newer. There are two kinds of update.

## Over the air

Changes to the app's TypeScript and images reach installed apps through EAS Update, without TestFlight or a review.

1. Merge the change. Put what users will notice in `extra.updateNotes` in `mobile/app.json`, as a list of short lines.
   The app shows them.
2. From `mobile/`, run `eas workflow:run update.yml`. It publishes to the `production` channel, which reaches every
   installed production build with the same native code.
3. To withdraw it, run `eas update:rollback`. Apps then offer to go back.

An update only fits builds with the same *runtime version*, a fingerprint of the native code
(`runtimeVersion.policy: fingerprint`, exceptions in `fingerprint.config.js`). Adding a native module, a config plugin,
a permission or a new Expo SDK changes it, and then a new build is needed. Over-the-air updates work from the first
build made with EAS that contains `expo-updates`; earlier builds and Codemagic builds do not get them. Apple allows them
for fixes and improvements that do not change what the app is for.

The app looks for updates when it opens or comes back, at most every 30 minutes, downloads in the background and
installs at the next start. Users can turn that off. Updates are served over HTTPS and are not signed: code signing
needs a paid Expo plan, so whoever can publish to the Expo project can change the app's code. Keep that access small.

## A new build

1. `eas workflow:run testflight.yml` builds and uploads to TestFlight.
2. When Apple has processed it, add it to `backend/app/ios_release.json` (version, build number, upload date, notes)
   and deploy the server. Not before: the app offers a build as soon as the server lists it.
3. Set `channel` to `appstore` there once the app is in the App Store.

The app asks its own server for that list (`GET /api/v1/app/releases`, any signed-in account or the demo) and opens
TestFlight or the App Store at an address built into the app. A server without the list
cannot know about newer builds, and the app says so instead of claiming to be up to date;
an outdated list only knows the builds in it. TestFlight builds stop
working 90 days after their upload; the app shows the date.
