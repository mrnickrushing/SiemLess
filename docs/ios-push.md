# Push notifications

The server sends notifications for new alerts and for response actions waiting for approval, through Expo's push
service or straight to Apple (APNs). Push is off until one of them is configured.

| | Expo | Straight to Apple |
|---|---|---|
| Server setup | `EXPO_PUSH=true` | An Apple push key on the server |
| Works with the app from TestFlight or the App Store | Yes, on any server | Only if you hold the publisher's key |
| Who sees the notifications | Expo and Apple | Apple |

## Expo

1. Set `EXPO_PUSH=true` on the server and restart it. The server must be able to reach `https://exp.host`.
2. If the Expo project enforces push security, also set `EXPO_ACCESS_TOKEN`. Without it, anyone who learns a device's
   push token can send that device a notification.
3. In the app (build 3 or later), open **More > Notifications**, turn them on, and tap **Send a test**.

The publisher's Apple push key is kept by Expo (`eas credentials`, **Push Notifications**), not on the server. Expo
reports delivery problems later, so the server reads its receipts 15 minutes after sending: it logs refusals, such as
`InvalidCredentials` when Expo has no valid key, and forgets devices that no longer accept notifications.

## Straight to Apple

`EXPO_PUSH` must be off.

1. In the [Apple Developer portal](https://developer.apple.com/account/resources/authkeys/list), under **Keys**, create
   a key with **Apple Push Notifications service (APNs)** enabled, for both the sandbox and production. Apple lets you
   download the `.p8` file once.
2. Set these on the server, and restart it:

   | Variable | Value |
   |---|---|
   | `APNS_TEAM_ID` | Team ID of the Apple developer account that signs the app |
   | `APNS_KEY_ID` | The key's 10-character ID |
   | `APNS_PRIVATE_KEY` | Contents of the `.p8` file: PEM, PEM with `\n` for line breaks, or base64 |
   | `APNS_TOPIC` | Bundle ID; default `com.rushingtechnologies.siemless` |

   The key must belong to the team that signs the app, so it works only for builds signed by that team. Treat it as a
   secret: whoever holds it can send notifications to every device with the app.
3. In the app, open **More > Notifications**, turn them on, and tap **Send a test**.

## Behavior

* Each device chooses a minimum severity (critical by default) and whether approval requests ring.
* Notifications say only that something needs attention. Users can choose to include the alert's title, which then
  passes through Apple (and Expo, if used) and can appear on the lock screen.
* Each device is tied to one app session. Signing out, revoking the session or deleting the account stops them, and
  so does the end of the session 30 days after sign-in.
* Repeat hits on an existing alert do not ring. Notifications older than an hour are dropped, and a device gets at
  most 20 in 10 minutes.
