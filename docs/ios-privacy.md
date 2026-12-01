# SiemLess for iOS: privacy policy

Publisher: Rushing Technologies. Last updated 30 November 2026.

**The app has no analytics, advertising or tracking, and does not contact any service other than the server you
sign in to, the demo server if you open the demo, Expo to look for app updates (you can turn that off), and Apple and
Expo if you turn on notifications.**

* **Your server.** The server address, username, password and one-time code you enter are sent over HTTPS to the
  SiemLess server you name, which your organization runs and controls. Its operator decides what it stores and logs.
  The app sends that server the device label "SiemLess iOS" when you sign in.
* **On your device.** Session tokens and the server address are kept in the iOS Keychain on this device only. Your
  password is not stored. Signing out deletes the session and asks the server to revoke it.
* **The demo.** "Explore the demo" opens a read-only demo server operated by Rushing Technologies. It shows sample
  data and asks for no personal information. Like most web servers it writes the address requests come from to
  its operational logs, which are used only to run and protect the service.
* **Notifications.** Off unless you turn them on. The app then sends your device's push token to your server, which
  keeps it with your notification settings and sends notifications to you through Apple. If your server sends them
  through Expo's push service (650 Industries, Inc.), the app first registers your device with Expo, which receives its
  push token and an installation identifier and passes the notifications on to Apple. They leave out what the alert is
  about unless you turn on "Show details". Turning them off deletes the token from your server, and signing out asks
  your server to. Expo may keep its registration of the device.
* **Updates.** When it opens, the app asks Expo's update service (650 Industries, Inc.) for a newer version of itself.
  Expo receives the app's version, a random installation identifier and, like any web server, your network address; it
  receives nothing about your server, your account or your data. "Update automatically" under More > Updates turns this
  off, and the app then contacts Expo for updates only when you press "Check for updates". Which builds exist in
  TestFlight or the App Store is asked of your own server.
* **Network.** The app does not look at the network your phone is on. Devices, scans and checks come from your server,
  where agents that your organization installed and configured report them. When somebody there looks for known
  vulnerabilities of a device, your server sends its product name and version to the US National Vulnerability Database.
* **AI triage.** If your server's operator has set it up, pressing an AI triage button makes your server send that
  event and related records to Anthropic (Anthropic, PBC) to be explained. The app itself sends them nowhere.
* **Accounts.** You can register on your server with an invite code from its administrator. The app sends the code,
  the username and the password you choose to that server only. "Delete account" in the app removes your account, its
  API tokens and its sessions from that server; records of past activity in the organization's audit log, and any
  backups, remain under the control of its operator.

Questions: open an issue at <https://github.com/mrnickrushing/SiemLess/issues>. Do not include confidential
information in a public issue; report security problems as described in [SECURITY.md](../SECURITY.md).
