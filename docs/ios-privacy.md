# SiemLess for iOS: privacy policy

Publisher: Rushing Technologies. Last updated 29 November 2026.

**The app has no analytics, advertising or tracking, and does not contact any service other than the server you
sign in to, or the demo server if you open the demo.**

* **Your server.** The server address, username, password and one-time code you enter are sent over HTTPS to the
  SiemLess server you name, which your organization runs and controls. Its operator decides what it stores and logs.
  The app sends that server the device label "SiemLess iOS" when you sign in.
* **On your device.** Session tokens and the server address are kept in the iOS Keychain on this device only. Your
  password is not stored. Signing out deletes the session and asks the server to revoke it.
* **The demo.** "Explore the demo" opens a read-only demo server operated by Rushing Technologies. It shows sample
  data and asks for no personal information. Like most web servers it writes the address requests come from to
  its operational logs, which are used only to run and protect the service.
* **Accounts.** The app does not create accounts. To change or delete an account, ask the operator of your server.

Questions: open an issue at <https://github.com/mrnickrushing/SiemLess/issues>. Do not include confidential
information in a public issue; report security problems as described in [SECURITY.md](../SECURITY.md).
