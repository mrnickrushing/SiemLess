# Push notifications

The server sends notifications for new alerts and for response actions waiting for approval straight to Apple (APNs).
There is no third-party push service. Push is off until a key is configured.

## Set up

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
  passes through Apple and can appear on the lock screen.
* Each device is tied to one app session. Signing out, revoking the session or deleting the account stops them, and
  so does the end of the session 30 days after sign-in.
* Repeat hits on an existing alert do not ring. Notifications older than an hour are dropped, and a device gets at
  most 20 in 10 minutes.
