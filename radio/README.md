# Pocket radio

A board the size of a thumb that lists the Wi-Fi routers in reach and tells the SiemLess app over Bluetooth. iOS shows no app the
Wi-Fi around it, and this works around that without touching iOS.

- **Board:** an ESP32-C5 (hears 2.4 and 5 GHz). An ESP32-C3 works too, but hears only 2.4 GHz. Power: any USB power bank.
- **It only listens.** Scans are passive, so nothing is sent on Wi-Fi. It reads the beacons routers send to everybody, joins nothing
  and keeps nothing but the pairing.
- **Pairing:** a new phone can pair only in the first two minutes after power-on, and only one phone is connected at a time. The
  board has no screen, so pairing shows no number: do it where nobody else is pairing with it. What it tells is encrypted.
- **What strangers get:** without pairing, its name and that it is there. With physical access, anything: the flash is not encrypted.

## Building and flashing

The workflow *Pocket radio* compiles it; the file is in the run's artifact. With ESP-IDF 5.5 on your own machine:

```sh
cd radio && idf.py set-target esp32c5 && idf.py -p /dev/ttyACM0 flash
```

Or write the artifact: `esptool.py --chip esp32c5 -p /dev/ttyACM0 write_flash 0x0 siemless-radio-esp32c5.bin`.
`main/frame.h` says what the messages look like; `mobile/src/radio.ts` takes them apart.
