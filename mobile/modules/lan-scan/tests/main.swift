import Foundation
setvbuf(stdout, nil, _IOLBF, 0)
let a = CommandLine.arguments
func show(_ f: Facts) { for x in f.all { print("   \(x.section) | \(x.label) | \(x.value)") } }
switch a[1] {
case "fuzz":
  var rng = SystemRandomNumberGenerator(); var n = 0
  var seeds: [[UInt8]] = [MDNS.all, "x"].map { DNS.query($0, type: 12) } + [NetBIOS.query, SNMP.query, TLS.hello(), SMB.negotiate, SMB.setup, IPP.query("10.0.0.1"), SSDP.search("10.0.0.1"), Array("HTTP/1.1 200 OK\r\nServer: x\r\nTransfer-Encoding: chunked\r\nLocation: http://10.0.0.1:99999999999/x\r\n\r\n5\r\n<titl\r\n7fffffffffffffff\r\n".utf8), Array("{\"name\":[[[{\"a\":1}]]]}".utf8)]
  for f in a[3...] { if let d = FileManager.default.contents(atPath: f) { seeds.append(Array(d)) } }
  for s in seeds { var r = s; if r.count > 3 { r[2] = 0x84; seeds.append(r) } }
  let end = Date().addingTimeInterval(Double(a[2])!)
  while Date() < end {
    var b = seeds.randomElement(using: &rng)!
    for _ in 0..<Int.random(in: 1...12) { if b.isEmpty { break }; let i = Int.random(in: 0..<b.count)
      switch Int.random(in: 0...5) { case 0: b[i] = UInt8.random(in: 0...255); case 1: b[i] = 255; case 2: b.remove(at: i); case 3: b.insert(UInt8.random(in: 0...255), at: i); case 4: b = Array(b[..<i]); default: b += b[i...].prefix(40) } }
    _ = MDNS.types(b); _ = MDNS.facts(b); _ = NetBIOS.facts(b); _ = SSDP.facts(b); _ = SSDP.location(b, host: "10.0.0.1"); _ = SSDP.description(text(b)); _ = HTTP.facts(b, section: "x"); _ = HTTP.body(b)
    _ = SNMP.facts(b); _ = TLS.facts(b, section: "x"); _ = SMB.version(b); _ = SMB.facts(b); _ = IPP.facts(b); _ = JSONFacts.facts(b, section: "x"); n += 1
  }
  print("fuzzed", n)
case "net": for s in subnets() { print(s.interface, ipText(s.address), s.cidr) }
case "scan":
  let net = subnets().first { $0.interface == a[2] }!, e = Engine(net: net), t = Date(); var seen: [(UInt32, Double)] = []
  do { try e.sweep(progress: { _, _ in }, found: { seen.append(($0, $1)) }); print("found", seen.map { ipText($0.0) }.sorted(), "in", Int(Date().timeIntervalSince(t)), "s")
    for (ip, _) in seen { let p = try e.scanPorts(ip, Engine.ports + [8200, 2323], progress: { _, _ in }); print(ipText(ip), p); let t = Date(); show(try e.inspect(ip, ports: p, step: { _ in })); print("   took", Int(Date().timeIntervalSince(t))) } } catch { print("error", error) }
  do { try e.ok(ipValue("8.8.8.8")!); print("BAD outside allowed") } catch { print("outside:", error) }
  do { _ = try e.talk(ipValue("192.168.55.1")!, 80, []); print("BAD") } catch { print("other private:", error) }
case "moved":
  var here = true; let net = subnets().first { $0.interface == a[2] }!, e = Engine(net: net, now: { here ? [net] : [] }); var n = 0, at = 0
  do { try e.connect(net.hosts.map { ($0, 9) }, tried: { n = $0; if n > 100 { if here { at = n }; here = false } }) { _, _, _, _ in }; print("BAD went on") } catch { print("moved:", error, "tried", n, "of", net.hosts.count, "moved at", at) }
case "unit":
  var bad = 0
  func eq<T: Equatable>(_ a: T, _ b: T, _ l: Int = #line) { if a != b { bad += 1; print("BAD line", l, a, b) } }
  eq(ipValue("1.2.3"), nil); eq(ipValue("256.1.1.1"), nil); eq(ipValue("+1.2.3.4"), nil); eq(ipValue("10.0.0.1"), 0x0A000001)
  for (s, ok) in [("8.8.8.8", false), ("172.32.0.1", false), ("172.31.0.1", true), ("169.254.1.1", false), ("127.0.0.1", false), ("100.64.0.1", false), ("192.169.0.1", false)] { eq(Subnet(interface: "x", address: ipValue(s)!, prefix: 24) != nil, ok) }
  let w = Subnet(interface: "x", address: ipValue("10.1.2.3")!, prefix: 8)!; eq(w.prefix, 22); eq(w.hosts.count, 1022); eq(w.cidr, "10.1.0.0/22"); eq(w.has(ipValue("10.1.4.1")!), false); eq(w.has(ipValue("10.1.3.255")!), false); eq(w.has(ipValue("10.1.0.0")!), false)
  eq(Subnet(interface: "x", address: ipValue("10.1.2.3")!, prefix: 32)!.hosts.count, 0); eq(Subnet(interface: "x", address: ipValue("10.1.2.3")!, prefix: 30)!.hosts.count, 2); eq(Subnet(interface: "x", address: ipValue("10.1.2.3")!, prefix: 0), nil)
  eq(clean("a\u{202E}b\u{0}\n  c\u{200B}"), "a b c"); eq(clean(String(repeating: "x", count: 900)).count, 300)
  eq(SSDP.location(Array("HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.9:80/x\r\n\r\n".utf8), host: "10.0.0.1")?.1, nil)
  eq(SSDP.location(Array("HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.1:81/x?a=1\r\n\r\n".utf8), host: "10.0.0.1")?.1, "/x?a=1")
  eq(text(HTTP.body(Array("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n".utf8))), "abcde")
  let home = Subnet(interface: "x", address: ipValue("10.1.2.3")!, prefix: 24)!, other = Subnet(interface: "x", address: ipValue("10.1.2.4")!, prefix: 24)!
  func refused(_ e: Engine, _ f: (Engine) throws -> Void) -> String { do { try f(e); return "allowed" } catch { return "\(error)" } }
  var place = [home]; let live = Engine(net: home, now: { place })
  eq(refused(live) { try $0.ok(ipValue("10.1.2.9")!) }, "allowed")
  for s in ["8.8.8.8", "10.1.3.1", "192.168.1.1", "10.1.2.0", "10.1.2.255"] {
    let ip = ipValue(s)!
    eq(refused(live) { try $0.ok(ip) }, "outside"); eq(refused(live) { try $0.connect([(ip, 80)]) { _, _, _, _ in } }, "outside"); eq(refused(live) { try $0.ping([ip]) { _, _ in } }, "outside")
    eq(refused(live) { _ = try $0.talk(ip, 80, []) }, "outside"); eq(refused(live) { _ = try $0.ask(ip, 53, []) }, "outside"); eq(refused(live) { _ = try $0.inspect(ip, ports: [80], step: { _ in }) }, "outside")
  }
  place = [other]; usleep(250_000)
  eq(refused(live) { try $0.ok() }, "moved"); place = [home]; eq(refused(live) { try $0.ok() }, "stopped")  // coming back does not resume it
  let off = Engine(net: home, now: { [home] }); off.stop(); eq(refused(off) { try $0.ok() }, "stopped")
  let loop: [UInt8] = [0x51, 0x53, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 1, 0, 2, 0xC0, 12]
  eq(DNS.records(loop).count, 0); eq(DNS.name(Bytes(loop), 12)?.1, nil)
  eq(MDNS.types(DNS.query(MDNS.all, type: 12)), [])
  if let p = SSDP.location(Array("HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.1/a b\r\n\r\n".utf8), host: "10.0.0.1")?.1 { eq(p, "/a%20b") }  // never a bare space, which could end the request line
  for p in [9100, 515, 102, 502, 47808] { eq(Engine.silent.contains(p), true) }
  // Nothing is ever sent to those, not even if a device says that its description is there.
  let trap = socket(AF_INET, stream, 0); var one: Int32 = 1; setsockopt(trap, SOL_SOCKET, SO_REUSEADDR, &one, 4)
  let me = subnets().first
  if let me, let e = Optional(Engine(net: me)) {
    var at = sockaddr_in(); at.sin_family = sa_family_t(AF_INET); at.sin_port = in_port_t(9100).bigEndian; at.sin_addr.s_addr = me.address.bigEndian
    let bound = withUnsafePointer(to: &at) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(trap, $0, 16) } } == 0 && listen(trap, 4) == 0
    if bound { _ = try? e.talk(me.address, 9100, HTTP.get(ipText(me.address), "/x")); var q = pollfd(fd: trap, events: Int16(POLLIN), revents: 0); eq(poll(&q, 1, 300), 0) }
  }
  close(trap)
  print("unit done"); if bad > 0 { exit(1) }
default: break
}
