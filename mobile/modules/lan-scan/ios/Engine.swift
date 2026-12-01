import Foundation
#if canImport(Darwin)
import Darwin
let stream = SOCK_STREAM, dgram = SOCK_DGRAM, icmp = Int32(IPPROTO_ICMP), quiet: Int32 = 0
#else
import Glibc
let stream = Int32(SOCK_STREAM.rawValue), dgram = Int32(SOCK_DGRAM.rawValue), icmp = Int32(IPPROTO_ICMP), quiet = Int32(MSG_NOSIGNAL)
#endif

enum LanError: Error { case moved, stopped, outside, denied }

/// The private IPv4 networks of this device's own interfaces.
func subnets() -> [Subnet] {
  var first: UnsafeMutablePointer<ifaddrs>?
  guard getifaddrs(&first) == 0 else { return [] }
  defer { freeifaddrs(first) }
  var out: [Subnet] = [], p = first
  while let i = p {
    p = i.pointee.ifa_next
    guard let a = i.pointee.ifa_addr, let m = i.pointee.ifa_netmask, a.pointee.sa_family == sa_family_t(AF_INET), Int32(i.pointee.ifa_flags) & 1 != 0 else { continue }
    func v(_ s: UnsafeMutablePointer<sockaddr>) -> UInt32 { s.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) } }
    if let s = Subnet(interface: String(cString: i.pointee.ifa_name), address: v(a), prefix: v(m).nonzeroBitCount) { out.append(s) }
  }
  return out
}

final class Engine: @unchecked Sendable {
  let net: Subnet
  private let now: () -> [Subnet], lock = NSLock()
  private var halted = false, checked = DispatchTime(uptimeNanoseconds: 0)
  static let width = 96, small = 700, knock = [80, 443, 22, 445, 62078, 7000, 8080, 53]
  static let ports = [21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 389, 443, 445, 515, 548, 554, 587, 631, 636, 873, 902, 993, 995, 1080, 1400, 1433, 1521, 1723, 1883, 1900, 2000, 2049, 2222, 2323, 2375, 2376, 3000, 3128, 3306, 3389, 3689, 4000, 4443, 4567, 5000, 5001, 5009, 5060, 5061, 5222, 5353, 5357, 5432, 5555, 5601, 5672, 5900, 5901, 5985, 5986, 6053, 6379, 6443, 6666, 6667, 7000, 7001, 7070, 7100, 7547, 7676, 8000, 8001, 8002, 8006, 8008, 8009, 8060, 8080, 8081, 8086, 8088, 8089, 8096, 8123, 8181, 8200, 8443, 8554, 8834, 8883, 8888, 8899, 9000, 9090, 9091, 9100, 9200, 9443, 9999, 10000, 10001, 10443, 11211, 16992, 27017, 32400, 32469, 34567, 37777, 49152, 49153, 51827, 55443, 62078]

  init(net: Subnet, now: @escaping () -> [Subnet] = subnets) { self.net = net; self.now = now }
  func stop() { lock.lock(); halted = true; lock.unlock() }

  /// Before anything is sent: still allowed, and still on the network that was chosen.
  func ok(_ ip: UInt32? = nil) throws {
    if let ip, !net.has(ip) { throw LanError.outside }
    lock.lock(); defer { lock.unlock() }
    if halted { throw LanError.stopped }
    let t = DispatchTime.now()
    if t.uptimeNanoseconds - checked.uptimeNanoseconds > 200_000_000 {
      guard now().contains(net) else { halted = true; throw LanError.moved }
      checked = t
    }
  }

  private func open(_ kind: Int32, _ proto: Int32 = 0) -> Int32? {
    let fd = socket(AF_INET, kind, proto)
    guard fd >= 0 else { return nil }
    _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK)
    #if canImport(Darwin)
    var on: Int32 = 1, index = Int32(bitPattern: if_nametoindex(net.interface))
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    guard index != 0, setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<Int32>.size)) == 0 else { close(fd); return nil }  // never through a VPN or the mobile network
    #endif
    return fd
  }
  private func with<T>(_ ip: UInt32, _ port: Int, _ f: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
    var a = sockaddr_in()
    a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = ip.bigEndian
    return withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { f($0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
  }
  private func ms(_ t: DispatchTime) -> Double { Double(DispatchTime.now().uptimeNanoseconds - t.uptimeNanoseconds) / 1e6 }

  /// Tries many TCP ports at once. `each` hears of every port that was accepted or refused.
  func connect(_ targets: [(UInt32, Int)], timeout: Double = 700, tried: ((Int) -> Void)? = nil, each: (UInt32, Int, Bool, Double) -> Void) throws {
    var next = 0, live: [(fd: Int32, ip: UInt32, port: Int, at: DispatchTime)] = []
    defer { for l in live { close(l.fd) } }
    while next < targets.count || !live.isEmpty {
      try ok()
      while live.count < Engine.width, next < targets.count {
        let (ip, port) = targets[next]
        try ok(ip)
        guard let fd = open(stream) else { if live.isEmpty { next += 1 }; break }
        next += 1
        let at = DispatchTime.now(), r = with(ip, port) { sys_connect(fd, $0, $1) }, e = errno
        if r == 0 { each(ip, port, true, ms(at)); close(fd) }
        else if e == EINPROGRESS { live.append((fd, ip, port, at)) }
        else { close(fd); if e == ECONNREFUSED { each(ip, port, false, ms(at)) } }
      }
      if !live.isEmpty {
        var fds = live.map { pollfd(fd: $0.fd, events: Int16(POLLOUT), revents: 0) }
        _ = poll(&fds, nfds_t(fds.count), 25)
        var keep: [(fd: Int32, ip: UInt32, port: Int, at: DispatchTime)] = []
        for (i, l) in live.enumerated() {
          if fds[i].revents != 0 {
            var e: Int32 = 0, n = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(l.fd, SOL_SOCKET, SO_ERROR, &e, &n)
            if e == 0 { each(l.ip, l.port, true, ms(l.at)) } else if e == ECONNREFUSED || e == ECONNRESET { each(l.ip, l.port, false, ms(l.at)) }
            close(l.fd)
          } else if ms(l.at) > timeout { close(l.fd) } else { keep.append(l) }
        }
        live = keep
      }
      tried?(next - live.count)
    }
  }

  /// Pings, where the system lets an app do that. Answers are matched by the address they come from.
  func ping(_ ips: [UInt32], wait: Double = 1200, each: (UInt32, Double) -> Void) throws {
    for ip in ips { try ok(ip) }
    guard let fd = open(dgram, icmp) else { return }
    defer { close(fd) }
    var sent: [UInt32: DispatchTime] = [:], buf = [UInt8](repeating: 0, count: 2048)
    func read() {
      while true {
        var a = sockaddr_in(), n = socklen_t(MemoryLayout<sockaddr_in>.size)
        let got = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &n) } }
        guard got > 0 else { return }
        let at = buf[0] >> 4 == 4 ? Int(buf[0] & 15) * 4 : 0  // Apple's systems include the IP header
        if at < got, buf[at] == 0, let t = sent.removeValue(forKey: UInt32(bigEndian: a.sin_addr.s_addr)) { each(UInt32(bigEndian: a.sin_addr.s_addr), ms(t)) }
      }
    }
    for (i, ip) in ips.enumerated() {
      try ok(ip)
      var m: [UInt8] = [8, 0, 0, 0, 0x51, 0x53, UInt8(i >> 8 & 255), UInt8(i & 255)]
      var s = stride(from: 0, to: 8, by: 2).reduce(UInt32(0)) { $0 + (UInt32(m[$1]) << 8 | UInt32(m[$1 + 1])) }
      s = (s >> 16) + (s & 0xFFFF); s = ~(s + (s >> 16)) & 0xFFFF
      m[2] = UInt8(s >> 8); m[3] = UInt8(s & 255)
      sent[ip] = DispatchTime.now()
      _ = with(ip, 0) { sendto(fd, m, m.count, quiet, $0, $1) }
      if i % 16 == 15 { read(); usleep(4000) }
    }
    let end = DispatchTime.now()
    while ms(end) < wait, !sent.isEmpty { try ok(); var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0); _ = poll(&p, 1, 50); read() }
  }

  /// Who is there. An address counts once it answers a ping, or accepts or refuses a connection.
  func sweep(progress: @escaping (Int, Int) -> Void, found: @escaping (UInt32, Double) -> Void) throws {
    var seen = Set<UInt32>()
    let hosts = net.hosts.filter { $0 != net.address }
    let hit: (UInt32, Double) -> Void = { if seen.insert($0).inserted { found($0, $1) } }
    try ping(hosts, each: hit)
    let total = hosts.count * Engine.knock.count
    var base = 0
    for port in Engine.knock {
      let left = hosts.filter { !seen.contains($0) }
      try connect(left.map { ($0, port) }, tried: { progress(base + $0, total) }) { ip, _, _, t in hit(ip, t) }
      base += hosts.count; progress(base, total)
    }
    if seen.isEmpty { throw LanError.denied }  // not even the router: most likely iOS's "Local Network" switch is off for the app
  }

  func scanPorts(_ ip: UInt32, _ ports: [Int], progress: @escaping (Int, Int) -> Void) throws -> [Int] {
    var open: [Int] = []; let list = Array(Set(ports)).sorted()
    try connect(list.map { (ip, $0) }, timeout: list.count > 2000 ? 400 : 700, tried: { progress($0, list.count) }) { _, p, yes, _ in if yes { open.append(p) } }
    return open.sorted()
  }

  /// One TCP conversation: what is sent, and what came back until `enough`, the end, or the time is up.
  func talk(_ ip: UInt32, _ port: Int, _ send: [UInt8], limit: Int = 131072, timeout: Double = 2500, enough: ([UInt8]) -> Bool = { _ in false }, then: [UInt8]? = nil) throws -> [[UInt8]] {
    try ok(ip)
    guard !Engine.silent.contains(port) else { return [] }  // a device may name one of them as the place of its description
    guard let fd = open(stream) else { return [] }
    defer { close(fd) }
    _ = with(ip, port) { sys_connect(fd, $0, $1) }
    let start = DispatchTime.now(); var out = send, got: [UInt8] = [], answers: [[UInt8]] = [], ready = false, more = then, buf = [UInt8](repeating: 0, count: 16384)
    while ms(start) < timeout {
      try ok(ip)
      var p = pollfd(fd: fd, events: Int16(!ready || !out.isEmpty ? POLLIN | POLLOUT : POLLIN), revents: 0)
      guard poll(&p, 1, 50) > 0 else { continue }
      if p.revents & Int16(POLLOUT) != 0 { ready = true; if !out.isEmpty { let n = sys_send(fd, out, out.count, quiet); if n > 0 { out.removeFirst(n) } else if errno != EAGAIN { break } } }
      if p.revents & Int16(POLLIN) != 0 {
        let n = recv(fd, &buf, buf.count, 0)
        if n <= 0 { break }
        got += buf[..<n]
        if enough(got) || got.count >= limit { if let m = more { answers.append(got); got = []; out = m; more = nil } else { break } }
      } else if p.revents & Int16(POLLERR | POLLHUP) != 0 { break }
    }
    return got.isEmpty ? answers : answers + [got]
  }

  /// One UDP question, asked twice if nobody answers. Only answers from the device itself count.
  func ask(_ ip: UInt32, _ port: Int, _ q: [UInt8], wait: Double = 900, all: Bool = false) throws -> [[UInt8]] {
    try ok(ip)
    guard let fd = open(dgram) else { return [] }
    defer { close(fd) }
    var out: [[UInt8]] = [], buf = [UInt8](repeating: 0, count: 9000)
    for _ in 0..<2 {
      try ok(ip)
      _ = with(ip, port) { sendto(fd, q, q.count, quiet, $0, $1) }
      let t = DispatchTime.now()
      while ms(t) < wait {
        try ok(ip)
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&p, 1, 50) > 0 else { continue }
        var a = sockaddr_in(), n = socklen_t(MemoryLayout<sockaddr_in>.size)
        let got = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &n) } }
        if got < 0 { if errno == ECONNREFUSED { return out }; continue }
        if got > 0, a.sin_addr.s_addr == ip.bigEndian { out.append(Array(buf[..<got])); if !all || out.count >= 20 { return out } }
      }
      if !out.isEmpty { break }
    }
    return out
  }

  /// Everything the device tells anybody who asks. No passwords are tried and nothing is changed.
  func inspect(_ ip: UInt32, ports: [Int], step: (String) -> Void) throws -> Facts {
    var f = Facts(); let host = ipText(ip), open = Set(ports)
    step("Bonjour")
    if let r = try ask(ip, 5353, DNS.query(MDNS.all, type: 12)).first {
      for t in Set(MDNS.types(r)).sorted().prefix(25) {
        f.add("Services", "Bonjour service", t.replacingOccurrences(of: ".local", with: ""))
        for a in try ask(ip, 5353, DNS.query(t, type: 12), wait: 500) {
          f.add(MDNS.facts(a)); let p = Bytes(a), all = DNS.records(a)
          for n in Set(all.filter { $0.type == 12 && $0.name.lowercased() == t.lowercased() }.compactMap { DNS.name(p, $0.at)?.0 }).prefix(6) where !all.contains(where: { $0.type == 16 }) {
            // A name with a dot in it cannot be asked for as plain text.
            if n.allSatisfy({ !$0.contains(".") }) { for x in try ask(ip, 5353, DNS.query(n.joined(separator: "."), type: 255), wait: 500) { f.add(MDNS.facts(x)) } }
          }
        }
      }
    }
    let rev = host.split(separator: ".").reversed().joined(separator: ".") + ".in-addr.arpa"
    for r in try ask(ip, 5353, DNS.query(rev, type: 12), wait: 500) { let p = Bytes(r); for x in DNS.records(r) where x.type == 12 { f.add("Bonjour", "Name", DNS.name(p, x.at)?.0.joined(separator: ".").replacingOccurrences(of: ".local", with: "")) } }
    step("Windows names"); for r in try ask(ip, 137, NetBIOS.query, wait: 600) { f.add(NetBIOS.facts(r)) }
    step("UPnP")
    var places = Set<String>()
    for r in try ask(ip, 1900, SSDP.search(host), wait: 1600, all: true) {
      f.add(SSDP.facts(r))
      if let (port, path) = SSDP.location(r, host: host), places.count < 4, places.insert("\(port)\(path)").inserted { f.add(SSDP.description(text(try body(ip, port, path)))) }
    }
    step("SNMP"); for r in try ask(ip, 161, SNMP.query, wait: 600) { f.add(SNMP.facts(r)) }
    if open.contains(53) { for r in try ask(ip, 53, DNS.query("version.bind", type: 16, cls: 3), wait: 600) { for x in DNS.records(r) where x.type == 16 { f.add("Port 53", "Software", DNS.txt(x.data).first.map { $0.1 == "yes" ? $0.0 : $0.0 + "=" + $0.1 }) } } }
    for (i, p) in ports.prefix(60).enumerated() { try ok(); step("Port \(p), \(i + 1) of \(min(ports.count, 60))"); try port(ip, p, &f) }
    return f
  }
  private func body(_ ip: UInt32, _ port: Int, _ path: String) throws -> [UInt8] {
    guard let r = try talk(ip, port, HTTP.get(ipText(ip), path)).first, text(Array(r.prefix(12))).hasPrefix("HTTP/1"), text(Array(r.prefix(12))).contains(" 200") else { return [] }
    return HTTP.body(r)
  }
  static let tls: Set<Int> = [443, 636, 853, 990, 993, 995, 4443, 5001, 5061, 5986, 6443, 8006, 8443, 8834, 8883, 9443, 10443, 16993]
  static let pages: [Int: [String]] = [8008: ["/setup/eureka_info"], 7000: ["/info"], 8060: ["/query/device-info"], 1400: ["/xml/device_description.xml"], 32400: ["/identity"], 80: ["/api/config", "/shelly"], 8001: ["/api/v2/"], 8096: ["/System/Info/Public"]]
  /// Services where an unexpected line can cause something to be printed, or to happen.
  static let silent: Set<Int> = [9100, 515, 102, 502, 2000, 47808, 44818, 20000]
  private func port(_ ip: UInt32, _ p: Int, _ f: inout Facts) throws {
    let s = "Port \(p)", host = ipText(ip)
    if Engine.silent.contains(p) { f.add(s, "Open", "yes"); return }
    if p == 445 {
      let frames: ([UInt8]) -> Bool = { b in let x = Bytes(b); return x.u24(1).map { b.count >= $0 + 4 } ?? false }
      let a = try talk(ip, p, SMB.negotiate, enough: frames, then: SMB.setup)
      if let r = a.first { f.add(SMB.version(r)) }; if a.count > 1 { f.add(SMB.facts(a[1])) }
      return
    }
    if p == 631, let r = try talk(ip, p, IPP.query(host)).first { f.add(IPP.facts(r)) }
    if Engine.tls.contains(p) { if let r = try talk(ip, p, TLS.hello(), enough: { TLS.certificate($0) != nil || $0.first != 22 }).first { f.add(TLS.facts(r, section: s)) }; return }
    if p == 554 || p == 8554 { if let r = try talk(ip, p, Array("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: SiemLess\r\n\r\n".utf8), timeout: 1200).first { f.add(HTTP.facts(r, section: s)) }; return }
    // Those that speak first say what they are; a web server waits for the question.
    if let b = try talk(ip, p, [], limit: 2048, timeout: [80, 8080, 8008, 8060, 1400, 631].contains(p) ? 0 : 700, enough: { $0.contains(10) }).first {
      f.add(s, "Says", text(Array(b.prefix(400)))); return
    }
    guard let r = try talk(ip, p, HTTP.get(host, "/"), limit: 65536, enough: { $0.count > 65000 }).first else { return }
    let web = HTTP.facts(r, section: s)
    if web.all.isEmpty { if r.first == 21 || r.first == 22 { f.add(s, "Encryption", "TLS") } else { f.add(s, "Says", text(Array(r.prefix(200)))) } }
    f.add(web)
    for path in Engine.pages[p] ?? [] {
      let b = try body(ip, p, path); if b.isEmpty { continue }
      let t = text(Array(b.prefix(65536)))
      f.add(JSONFacts.facts(b, section: s)); f.add(SSDP.description(t, s))
      if p == 8060 { for (k, l) in [("vendor-name", "Maker"), ("model-name", "Model"), ("user-device-name", "Name"), ("software-version", "Version"), ("serial-number", "Serial"), ("wifi-mac", "MAC"), ("network-name", "Wi-Fi"), ("uptime", "Seconds running")] { f.add(s, l, SSDP.tag(t, k)) } }
    }
  }
}
#if canImport(Darwin)
private func sys_connect(_ fd: Int32, _ a: UnsafePointer<sockaddr>, _ n: socklen_t) -> Int32 { Darwin.connect(fd, a, n) }
private func sys_send(_ fd: Int32, _ b: [UInt8], _ n: Int, _ f: Int32) -> Int { Darwin.send(fd, b, n, f) }
#else
private func sys_connect(_ fd: Int32, _ a: UnsafePointer<sockaddr>, _ n: socklen_t) -> Int32 { Glibc.connect(fd, a, n) }
private func sys_send(_ fd: Int32, _ b: [UInt8], _ n: Int, _ f: Int32) -> Int { Glibc.send(fd, b, n, f) }
#endif
