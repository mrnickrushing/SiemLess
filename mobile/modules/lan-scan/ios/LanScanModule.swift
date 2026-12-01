import ExpoModulesCore
import Network
import NetworkExtension

/// The app's side of the scanner. Everything that touches the network is in Engine.swift.
public final class LanScanModule: Module {
  private let queue = DispatchQueue(label: "siemless.lanscan", qos: .userInitiated, attributes: .concurrent)
  private let lock = NSLock()
  private var engine: Engine?

  public func definition() -> ModuleDefinition {
    Name("LanScan")
    Events("progress", "found")

    AsyncFunction("current") { (promise: Promise) in
      self.queue.async {
        guard let net = Self.wifi() else { promise.resolve(nil); return }
        let router = Self.router(net)
        NEHotspotNetwork.fetchCurrent { n in
          promise.resolve(["cidr": net.cidr, "address": ipText(net.address), "interface": net.interface, "addresses": net.hosts.count,
                           "router": router as Any? ?? NSNull(), "ssid": n?.ssid as Any? ?? NSNull(), "bssid": n?.bssid as Any? ?? NSNull()])
        }
      }
    }

    AsyncFunction("sweep") { (cidr: String, promise: Promise) in
      self.run(cidr, promise) { e in
        var out: [[String: Any]] = []
        try e.sweep(progress: self.progress("sweep"), found: { ip, ms in
          let h: [String: Any] = ["ip": ipText(ip), "ms": ms]
          out.append(h); self.sendEvent("found", h)
        })
        return out
      }
    }

    AsyncFunction("inspect") { (cidr: String, address: String, every: Bool, promise: Promise) in
      self.run(cidr, promise) { e in
        guard let ip = ipValue(address) else { throw LanError.outside }
        let ports = try e.scanPorts(ip, every ? Array(1...65535) : Engine.ports, progress: self.progress("ports"))
        let facts = try e.inspect(ip, ports: ports, step: { self.sendEvent("progress", ["what": $0, "done": 0, "total": 0]) })
        return ["ports": ports, "facts": facts.all.map { ["section": $0.section, "label": $0.label, "value": $0.value] }]
      }
    }

    Function("stop") { self.lock.lock(); self.engine?.stop(); self.lock.unlock() }

    // iOS asks the person, and shows the network's name, before anything changes.
    AsyncFunction("join") { (ssid: String, password: String, promise: Promise) in
      let c = password.isEmpty ? NEHotspotConfiguration(ssid: ssid) : NEHotspotConfiguration(ssid: ssid, passphrase: password, isWEP: false)
      c.joinOnce = false
      NEHotspotConfigurationManager.shared.apply(c) { error in
        if let e = error as NSError?, !(e.domain == NEHotspotConfigurationErrorDomain && e.code == NEHotspotConfigurationError.alreadyAssociated.rawValue) {
          promise.reject(e.code == NEHotspotConfigurationError.userDenied.rawValue ? "denied" : "join", e.localizedDescription)
        } else { promise.resolve(nil) }
      }
    }

    AsyncFunction("leave") { (ssid: String) in NEHotspotConfigurationManager.shared.removeConfiguration(forSSID: ssid) }

    OnAppEntersBackground { self.lock.lock(); self.engine?.stop(); self.lock.unlock() }
    OnDestroy { self.lock.lock(); self.engine?.stop(); self.lock.unlock() }
  }

  /// One thing at a time, on the network the person saw when they started it.
  private func run(_ cidr: String, _ promise: Promise, _ f: @escaping (Engine) throws -> Any) {
    queue.async {
      guard let net = Self.wifi(), net.cidr == cidr else { promise.reject("moved", "The phone is on another network now."); return }
      let e = Engine(net: net, now: { Self.wifi().map { [$0] } ?? [] })
      self.lock.lock()
      if self.engine != nil { self.lock.unlock(); promise.reject("busy", "A scan is already running."); return }
      self.engine = e
      self.lock.unlock()
      defer { self.lock.lock(); self.engine = nil; self.lock.unlock() }
      do { promise.resolve(try f(e)) } catch LanError.moved { promise.reject("moved", "The phone left this network, so the scan was stopped.") } catch LanError.stopped { promise.reject("stopped", "The scan was stopped.") } catch LanError.denied { promise.reject("denied", "Nothing answered. If iOS asked about your local network, allow it (Settings, Privacy & Security, Local Network) and scan again. Guest networks often hide devices from each other.") } catch { promise.reject("outside", "That address is not on this network.") }
    }
  }

  private func progress(_ what: String) -> (Int, Int) -> Void {
    var last = DispatchTime(uptimeNanoseconds: 0)
    return { done, total in
      let t = DispatchTime.now()
      if t.uptimeNanoseconds - last.uptimeNanoseconds > 200_000_000 { last = t; self.sendEvent("progress", ["what": what, "done": done, "total": total]) }
    }
  }

  /// en0 is Wi-Fi on every iPhone and iPad. The mobile network, VPNs and the personal hotspot have other names.
  static func wifi() -> Subnet? { subnets().first { $0.interface == "en0" } }

  static func router(_ net: Subnet) -> String? {
    let m = NWPathMonitor(requiredInterfaceType: .wifi), done = DispatchSemaphore(value: 0)
    var out: String?
    m.pathUpdateHandler = { p in
      for case let .hostPort(host, _) in p.gateways {
        if case let .ipv4(a) = host { let s = a.rawValue.map { String($0) }.joined(separator: "."); if out == nil, let v = ipValue(s), net.has(v) { out = s } }
      }
      done.signal()
    }
    m.start(queue: DispatchQueue(label: "siemless.path"))
    _ = done.wait(timeout: .now() + 1)
    m.cancel()
    return out
  }
}
