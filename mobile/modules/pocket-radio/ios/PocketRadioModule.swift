import CoreBluetooth
import ExpoModulesCore

/// The app's side of the pocket radio (radio/ in this repository). Only a radio with our service is connected to, and
/// only for as long as one scan takes. What it says is taken apart in src/radio.ts.
public final class PocketRadioModule: Module {
  private var link: RadioLink?

  public func definition() -> ModuleDefinition {
    Name("PocketRadio")
    Events("step")

    AsyncFunction("scan") { (round: Int, promise: Promise) in
      guard self.link == nil else { promise.reject("busy", "A scan is running already."); return }
      let l = RadioLink(round: UInt8(truncatingIfNeeded: round), step: { [weak self] in self?.sendEvent("step", ["what": $0]) }) { [weak self] result in
        self?.link = nil
        switch result {
        case .success(let frames): promise.resolve(frames.map { $0.base64EncodedString() })
        case .failure(let e): promise.reject(e.code, e.text)
        }
      }
      self.link = l
      l.start()
    }.runOnQueue(.main)

    Function("cancel") { DispatchQueue.main.async { self.link?.end(.failure(RadioError("lost", "Stopped."))) } }
    OnDestroy { let l = self.link; DispatchQueue.main.async { l?.end(.failure(RadioError("lost", "Stopped."))) } }
  }
}

struct RadioError: Error {
  let code: String, text: String
  init(_ code: String, _ text: String) { self.code = code; self.text = text }
}

/// One scan, from finding the radio to hanging up. Everything happens on the main queue.
final class RadioLink: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
  private static let service = CBUUID(string: "5E1EB0D1-5149-4E55-8F10-9D0C51E37A01"), ask = CBUUID(string: "5E1EB0D1-5149-4E55-8F10-9D0C51E37A02"),
                     tell = CBUUID(string: "5E1EB0D1-5149-4E55-8F10-9D0C51E37A03")
  private let round: UInt8, step: (String) -> Void
  private var done: ((Result<[Data], RadioError>) -> Void)?
  private var central: CBCentralManager?, radio: CBPeripheral?, askWith: CBCharacteristic?
  private var frames: [Data] = [], timer: Timer?

  init(round: UInt8, step: @escaping (String) -> Void, done: @escaping (Result<[Data], RadioError>) -> Void) { self.round = round; self.step = step; self.done = done }

  func start() { central = CBCentralManager(delegate: self, queue: .main); wait(30, "slow", "Bluetooth did not answer.") }

  func end(_ r: Result<[Data], RadioError>) {
    guard let f = done else { return }
    done = nil; timer?.invalidate()
    if central?.state == .poweredOn { central?.stopScan(); if let p = radio { central?.cancelPeripheralConnection(p) } }
    central?.delegate = nil; radio?.delegate = nil
    f(r)
  }
  private func fail(_ code: String, _ text: String) { end(.failure(RadioError(code, text))) }
  private func wait(_ s: TimeInterval, _ code: String, _ text: String) {
    timer?.invalidate()
    timer = Timer.scheduledTimer(withTimeInterval: s, repeats: false) { [weak self] _ in self?.fail(code, text) }
  }

  func centralManagerDidUpdateState(_ c: CBCentralManager) {
    switch c.state {
    case .poweredOn:
      step("Looking for the radio"); wait(15, "missing", "No pocket radio in reach.")
      if let p = c.retrieveConnectedPeripherals(withServices: [Self.service]).first { connect(p) } else { c.scanForPeripherals(withServices: [Self.service]) }
    case .poweredOff: fail("off", "Bluetooth is off.")
    case .unauthorized: fail("denied", "SiemLess may not use Bluetooth. Allow it in Settings.")
    case .unsupported: fail("off", "This device has no Bluetooth.")
    default: break
    }
  }
  private func connect(_ p: CBPeripheral) {
    central?.stopScan(); radio = p; p.delegate = self
    step("Connecting"); wait(40, "pair", "The radio did not connect. To pair it, unplug it, plug it in again and scan within two minutes.")
    central?.connect(p)
  }
  func centralManager(_ c: CBCentralManager, didDiscover p: CBPeripheral, advertisementData: [String: Any], rssi: NSNumber) { if radio == nil { connect(p) } }
  func centralManager(_ c: CBCentralManager, didConnect p: CBPeripheral) { p.discoverServices([Self.service]) }
  func centralManager(_ c: CBCentralManager, didFailToConnect p: CBPeripheral, error: Error?) { fail("pair", "The radio did not accept this phone. Unplug it, plug it in again and scan within two minutes.") }
  func centralManager(_ c: CBCentralManager, didDisconnectPeripheral p: CBPeripheral, error: Error?) { fail(askWith == nil ? "pair" : "lost", askWith == nil ? "The radio did not accept this phone. Unplug it, plug it in again and scan within two minutes." : "The radio went away.") }

  func peripheral(_ p: CBPeripheral, didDiscoverServices error: Error?) {
    guard let s = p.services?.first(where: { $0.uuid == Self.service }) else { fail("missing", "That is not a SiemLess radio."); return }
    p.discoverCharacteristics([Self.ask, Self.tell], for: s)
  }
  func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor s: CBService, error: Error?) {
    guard let a = s.characteristics?.first(where: { $0.uuid == Self.ask }), let t = s.characteristics?.first(where: { $0.uuid == Self.tell }) else { fail("missing", "That is not a SiemLess radio."); return }
    askWith = nil; pending = a
    p.setNotifyValue(true, for: t)  // the radio wants encryption for it, so iOS asks to pair here
  }
  private var pending: CBCharacteristic?
  func peripheral(_ p: CBPeripheral, didUpdateNotificationStateFor c: CBCharacteristic, error: Error?) {
    guard error == nil, c.isNotifying, let a = pending else { fail("pair", "The radio did not accept this phone. Unplug it, plug it in again and scan within two minutes."); return }
    askWith = a
    step("Listening for Wi-Fi"); wait(45, "slow", "The radio did not answer in time.")
    p.writeValue(Data([1, round]), for: a, type: .withResponse)
  }
  func peripheral(_ p: CBPeripheral, didWriteValueFor c: CBCharacteristic, error: Error?) { if error != nil { fail("busy", "The radio did not take the question. Try again.") } }
  func peripheral(_ p: CBPeripheral, didUpdateValueFor c: CBCharacteristic, error: Error?) {
    guard error == nil, c.uuid == Self.tell, let d = c.value, d.count >= 3, d.count <= 64, d[d.startIndex + 1] == round else { return }
    frames.append(d)
    let kind = d[d.startIndex]
    if kind != 1 || frames.count >= 256 { end(.success(frames)) }
  }
}
