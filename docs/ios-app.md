# SiemLess for iOS

The native client lives in `mobile/`. It uses the existing SIEM API for overview metrics, alerts, cases, and cloud source health. API credentials are kept in iOS Keychain through Expo SecureStore; the app stores a short-lived access token and rotates a revocable refresh token.

## Run locally

```sh
cd mobile
npm install
EXPO_PUBLIC_SIEMLESS_API_URL=https://siem.example.com npm run ios
```

Use a reachable HTTPS SiemLess deployment. The sign-in screen also accepts the server URL directly. Accounts with MFA can enter a TOTP/recovery code; accounts in multiple organizations can supply the organization slug.

## Validate and build

```sh
npm run typecheck
npx expo install --check
npm run export:ios
```

App Store builds run on Codemagic (`codemagic.yaml`): `ios-check` archives and signs without uploading, and `ios-testflight` also uploads to TestFlight. Both need the `ios_credentials` variable group with an App Store Connect API key. This repository does not contain signing credentials.

**Explore the demo** on the sign-in screen opens the read-only public demo, without an account. Set `EXPO_PUBLIC_SIEMLESS_DEMO_URL` to use another demo server.

The UI follows iOS navigation and safe-area conventions with four top-level tabs, readable severity colors, and 44-point minimum interactive controls. The visual language uses a restrained neon-cyan and magenta palette over a high-contrast dark canvas.
