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

For device installation or App Store distribution, configure an Apple Developer team in EAS and run `eas build --platform ios --profile preview` or `eas build --platform ios --profile production`. App Store submission additionally requires App Store Connect credentials. This repository does not contain signing credentials.

The UI follows iOS navigation and safe-area conventions with four top-level tabs, readable severity colors, and 44-point minimum interactive controls. The visual language uses a restrained neon-cyan and magenta palette over a high-contrast dark canvas.
