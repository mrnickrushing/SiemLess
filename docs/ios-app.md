# SiemLess for iOS

The native client lives in `mobile/`. It uses the existing SIEM API for overview metrics, alerts, cases, and cloud source health. API credentials are kept in iOS Keychain through Expo SecureStore; the app stores a short-lived access token and rotates a revocable refresh token.

## Run locally

```sh
cd mobile
npm install
EXPO_PUBLIC_SIEMLESS_API_URL=https://siem.example.com npm run ios
```

Use a reachable HTTPS SiemLess deployment. The sign-in screen also accepts the server URL directly, and asks for a TOTP/recovery code or the organization slug when the server needs one.

## Accounts

Every account can read security data, so registration is by invitation. An admin issues a one-time code under **Settings → Registration Invites** in the web console (analyst or read-only, 7 days), and the new user enters it under **Create an account** in the app. Users can delete their own account from the account sheet; the bootstrap admin is configured on the server and cannot be deleted there. Servers older than migration 0034 answer 404, and the app says that registration is not available.

## Validate and build

```sh
npm run typecheck
npx expo install --check
npm run export:ios
```

App Store builds run on Codemagic (`codemagic.yaml`): `ios-check` archives and signs without uploading, and `ios-testflight` also uploads to TestFlight. Both use the App Store Connect key of the Codemagic Developer Portal integration. This repository does not contain signing credentials.

**Explore the demo** on the first screen opens the read-only public demo, without an account. Set `EXPO_PUBLIC_SIEMLESS_DEMO_URL` to use another demo server.

The UI follows iOS navigation and safe-area conventions with four top-level tabs, readable severity colors, and 44-point minimum interactive controls. The visual language is cyberpunk: neon cyan, magenta and yellow on near-black, HUD panels with corner brackets, and monospaced labels. Colors and the glow helper live in `mobile/src/theme.ts`, shared controls in `mobile/src/ui.tsx`.
