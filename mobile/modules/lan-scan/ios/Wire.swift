import Foundation

// What is asked, and how answers are read. Nothing here opens a connection.

// MARK: DNS, which mDNS and NetBIOS use too

struct Record { let name: String, type: Int, data: [UInt8], at: Int }

enum DNS {
  static func query(_ name: String, type: Int, cls: Int = 1, id: Int = 0x5153) -> [UInt8] {
    var q: [UInt8] = [UInt8(id >> 8), UInt8(id & 255), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    for l in name.split(separator: ".") { let u = Array(l.utf8.prefix(63)); q.append(UInt8(u.count)); q += u }
    return q + [0, UInt8(type >> 8), UInt8(type & 255), UInt8(cls >> 8), UInt8(cls & 255)]
  }
  /// The labels at a position, and where it ends. Compression pointers only ever lead backwards.
  static func name(_ p: Bytes, _ start: Int) -> ([String], Int)? {
    var out: [String] = [], i = start, end: Int?, limit = start, total = 0
    while true {
      guard let n = p.u8(i) else { return nil }
      if n == 0 { return (out, end ?? i + 1) }
      if n & 0xC0 == 0xC0 {
        guard let t = p.u16(i) else { return nil }
        if end == nil { end = i + 2 }
        guard t & 0x3FFF < limit else { return nil }
        i = t & 0x3FFF; limit = i
        continue
      }
      guard n < 64, let l = p.slice(i + 1, n) else { return nil }
      total += n + 1
      guard total < 256 else { return nil }
      out.append(text(l)); i += n + 1
    }
  }
  static func records(_ raw: [UInt8], id: Int = 0x5153) -> [Record] {
    let p = Bytes(raw)
    guard let got = p.u16(0), got == id || got == 0, let flags = p.u16(2), flags & 0x8000 != 0, let qd = p.u16(4), let an = p.u16(6), let ns = p.u16(8), let ar = p.u16(10), qd < 20 else { return [] }
    var i = 12, out: [Record] = []
    for _ in 0..<qd { guard let (_, e) = name(p, i) else { return [] }; i = e + 4 }
    for _ in 0..<min(an + ns + ar, 200) {
      guard let (n, e) = name(p, i), let type = p.u16(e), let len = p.u16(e + 8), let d = p.slice(e + 10, len) else { return out }
      out.append(Record(name: n.joined(separator: "."), type: type, data: d, at: e + 10)); i = e + 10 + len
    }
    return out
  }
  static func txt(_ d: [UInt8]) -> [(String, String)] {
    let p = Bytes(d); var i = 0, out: [(String, String)] = []
    while out.count < 40, let n = p.u8(i), let s = p.slice(i + 1, n) {
      i += n + 1
      let kv = text(s).split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
      if let k = kv.first, !k.isEmpty { out.append((String(k), kv.count > 1 ? String(kv[1]) : "yes")) }
    }
    return out
  }
}

enum MDNS {
  static let all = "_services._dns-sd._udp.local"
  static func types(_ raw: [UInt8]) -> [String] {
    let p = Bytes(raw)
    return DNS.records(raw).filter { $0.type == 12 && $0.name.lowercased() == all }.compactMap { DNS.name(p, $0.at)?.0.joined(separator: ".") }
      .filter { $0.range(of: "^_[A-Za-z0-9-]{1,40}\\._(tcp|udp)\\.local$", options: .regularExpression) != nil }
  }
  static let known = ["md": "Model", "am": "Model", "model": "Model", "ty": "Model", "usb_MDL": "Model", "usb_MFG": "Maker", "manufacturer": "Maker", "fn": "Name", "osxvers": "System", "srcvers": "Version", "fv": "Version", "sv": "Version", "version": "Version", "serialNumber": "Serial", "sn": "Serial", "deviceid": "MAC", "mac": "MAC"]
  static func facts(_ raw: [UInt8]) -> Facts {
    let p = Bytes(raw); var f = Facts()
    for r in DNS.records(raw) {
      let parts = r.name.components(separatedBy: "._"), s = "Bonjour " + (parts.count > 1 ? "_" + parts.dropFirst().joined(separator: "._").replacingOccurrences(of: ".local", with: "") : "")
      switch r.type {
      case 12: if let (n, _) = DNS.name(p, r.at), n.count > 3, r.name.hasPrefix("_"), !n[0].hasPrefix("_") {
        let svc = "Bonjour " + n[1...2].joined(separator: ".")
        f.add(svc, "Service name", n[0]); if !n[0].contains("@") { f.add(svc, "Name", n[0]) } }
      case 33: if let port = Bytes(r.data).u16(4), let (n, _) = DNS.name(p, r.at + 6) { f.add(s, "Port", String(port)); f.add(s, "Host", n.joined(separator: ".")) }
      case 16: for (k, v) in DNS.txt(r.data) { f.add(s, known[k] ?? k, v); if known[k] == nil { continue } }
      case 28: if r.data.count == 16 { f.add("Bonjour", "IPv6 address", stride(from: 0, to: 16, by: 2).map { String(Int(r.data[$0]) << 8 | Int(r.data[$0 + 1]), radix: 16) }.joined(separator: ":")) }
      default: break
      }
    }
    return f
  }
}

enum NetBIOS {
  /// "Tell me your names", which Windows and Samba answer with their hardware address.
  static let query: [UInt8] = [0x51, 0x53, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 0x43, 0x4B] + [UInt8](repeating: 0x41, count: 30) + [0, 0, 0x21, 0, 1]
  static func facts(_ raw: [UInt8]) -> Facts {
    var f = Facts()
    guard let r = DNS.records(raw).first(where: { $0.type == 0x21 }) else { return f }
    let p = Bytes(r.data)
    guard let n = p.u8(0) else { return f }
    for i in 0..<n {
      guard let name = p.slice(1 + i * 18, 15), let kind = p.u8(16 + i * 18), let flags = p.u16(17 + i * 18) else { return f }
      let group = flags & 0x8000 != 0, s = text(name)
      if kind == 0 { f.add("Windows name", group ? "Workgroup" : "Name", s) } else if kind == 0x20 { f.add("Windows name", "File server", s) }
    }
    if let mac = p.slice(1 + n * 18, 6), mac.contains(where: { $0 != 0 }) { f.add("Windows name", "MAC", hex(mac, ":")) }
    return f
  }
}

enum SSDP {
  static func search(_ host: String) -> [UInt8] { Array("M-SEARCH * HTTP/1.1\r\nHOST: \(host):1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n".utf8) }
  /// The description's address, only if it is on the device that was asked.
  static func location(_ raw: [UInt8], host: String) -> (Int, String)? {
    for (k, v) in HTTP.headers(raw) where k == "location" {
      guard let u = URLComponents(string: v), u.scheme == "http", u.host == host, let port = u.port ?? 80 as Int?, (1...65535).contains(port) else { continue }
      let path = (u.percentEncodedPath.isEmpty ? "/" : u.percentEncodedPath) + (u.percentEncodedQuery.map { "?" + $0 } ?? "")
      if path.utf8.allSatisfy({ $0 > 32 && $0 < 127 }) { return (port, path) }
    }
    return nil
  }
  static func facts(_ raw: [UInt8]) -> Facts {
    var f = Facts()
    for (k, v) in HTTP.headers(raw) { if k == "server" { f.add("UPnP", "Software", v) } else if k == "st" { f.add("UPnP", "Offers", v) } }
    return f
  }
  static let tags: [(String, String)] = [("friendlyName", "Name"), ("manufacturer", "Maker"), ("modelName", "Model"), ("modelNumber", "Model number"), ("modelDescription", "Description"), ("serialNumber", "Serial"), ("UDN", "Identifier"), ("deviceType", "Type"), ("presentationURL", "Page"), ("softwareVersion", "Version"), ("hardwareVersion", "Hardware version"), ("MACAddress", "MAC"), ("roomName", "Room"), ("displayName", "Product")]
  static func description(_ xml: String, _ section: String = "UPnP") -> Facts {
    var f = Facts(); for (t, l) in tags { f.add(section, l, tag(xml, t)) }; return f
  }
  static func tag(_ xml: String, _ name: String) -> String? {
    guard let a = xml.range(of: "<\(name)>"), let b = xml.range(of: "</\(name)>", range: a.upperBound..<xml.endIndex) else { return nil }
    return entities(String(xml[a.upperBound..<b.lowerBound].prefix(400)))
  }
}
func entities(_ s: String) -> String {
  var s = s
  for (a, b) in [("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&#39;", "'"), ("&apos;", "'"), ("&nbsp;", " "), ("&amp;", "&")] { s = s.replacingOccurrences(of: a, with: b) }
  return s
}

enum HTTP {
  static func get(_ host: String, _ path: String) -> [UInt8] { Array("GET \(path) HTTP/1.1\r\nHost: \(host)\r\nUser-Agent: SiemLess\r\nAccept: */*\r\nConnection: close\r\n\r\n".utf8) }
  static func split(_ raw: [UInt8]) -> (head: String, body: [UInt8]) {
    guard raw.count > 3 else { return (text(raw), []) }
    for i in 0..<(raw.count - 3) where raw[i] == 13 && raw[i + 1] == 10 && raw[i + 2] == 13 && raw[i + 3] == 10 { return (text(Array(raw[..<i])), Array(raw[(i + 4)...])) }
    return (text(raw), [])
  }
  static func headers(_ raw: [UInt8]) -> [(String, String)] {
    split(raw).head.replacingOccurrences(of: "\r\n", with: "\n").split(separator: "\n").dropFirst().prefix(60).compactMap { l in
      guard let c = l.firstIndex(of: ":") else { return nil }
      return (l[..<c].trimmingCharacters(in: .whitespaces).lowercased(), l[l.index(after: c)...].trimmingCharacters(in: .whitespaces))
    }
  }
  static func body(_ raw: [UInt8]) -> [UInt8] {
    let (_, body) = split(raw)
    guard headers(raw).contains(where: { $0.0 == "transfer-encoding" && $0.1.lowercased().contains("chunked") }) else { return body }
    var out: [UInt8] = [], i = 0
    while i < body.count, let nl = body[i...].firstIndex(of: 10), let n = Int(text(Array(body[i..<nl])).trimmingCharacters(in: .whitespacesAndNewlines).prefix { $0 != ";" }, radix: 16), n > 0, n <= body.count {
      out += body[(nl + 1)..<min(nl + 1 + n, body.count)]; i = nl + 1 + n + 2
    }
    return out
  }
  static func facts(_ raw: [UInt8], section: String) -> Facts {
    var f = Facts(); let s = text(raw.prefix(16).map { $0 })
    guard s.hasPrefix("HTTP/") || s.hasPrefix("RTSP/") else { return f }
    f.add(section, "Answer", String((split(raw).head.split(whereSeparator: { $0 == "\r\n" || $0 == "\n" }).first ?? "").prefix(80)))
    for (k, v) in headers(raw) {
      switch k {
      case "server": f.add(section, "Software", v)
      case "x-powered-by": f.add(section, "Powered by", v)
      case "www-authenticate": f.add(section, "Asks for a password", v)
      case "location": f.add(section, "Sends on to", v)
      case "public": f.add(section, "Methods", v)
      default: break
      }
    }
    let html = text(Array(body(raw).prefix(65536)))
    if let a = html.range(of: "<title[^>]{0,200}>", options: [.regularExpression, .caseInsensitive]), let b = html.range(of: "</title", options: .caseInsensitive, range: a.upperBound..<html.endIndex) { f.add(section, "Title", entities(String(html[a.upperBound..<b.lowerBound].prefix(300)))) }
    return f
  }
}

enum SNMP {
  /// Asks an SNMPv3 agent who it is, which needs no name and no password.
  static let query: [UInt8] = [0x30, 0x3A, 2, 1, 3, 0x30, 0x0F, 2, 2, 0x51, 0x53, 2, 3, 0, 0xFF, 0xE3, 4, 1, 4, 2, 1, 3, 4, 0x10, 0x30, 0x0E, 4, 0, 2, 1, 0, 2, 1, 0, 4, 0, 4, 0, 4, 0, 0x30, 0x12, 4, 0, 4, 0, 0xA0, 0x0C, 2, 2, 0x51, 0x53, 2, 1, 0, 2, 1, 0, 0x30, 0]
  static func facts(_ raw: [UInt8]) -> Facts {
    var f = Facts()
    guard let m = DER(raw).first?.kids, m.count > 2, m[0].int == 3, m[2].tag == 4, let u = DER(m[2].data).first?.kids, u.count > 2, u[0].tag == 4, u[0].data.count > 5 else { return f }
    let e = u[0].data, vendor = Int(e[0] & 0x7F) << 24 | Int(e[1]) << 16 | Int(e[2]) << 8 | Int(e[3])
    f.add("SNMP", "Maker's number", String(vendor)); f.add("SNMP", "Engine", hex(e))
    if e[4] == 3, e.count == 11 { f.add("SNMP", "MAC", hex(Array(e[5...]), ":")) }
    if e[4] == 4 { f.add("SNMP", "Name", text(Array(e[5...]))) }
    if let boots = u[1].int { f.add("SNMP", "Starts counted", String(boots)) }
    if let t = u[2].int { f.add("SNMP", "Running since its start", "\(t / 86400) days, \(t % 86400 / 3600) hours") }
    return f
  }
}

/// ASN.1, one level at a time.
struct Node {
  let tag: UInt8, data: [UInt8], start: Int
  var kids: [Node] { DER(data) }
  var int: Int? { tag == 2 && (1...7).contains(data.count) && data[0] < 128 ? data.reduce(0) { $0 << 8 | Int($1) } : nil }
}
func DER(_ b: [UInt8]) -> [Node] {
  let p = Bytes(b); var i = 0, out: [Node] = []
  while out.count < 300, let tag = p.u8(i), var n = p.u8(i + 1) {
    var h = 2
    if n & 0x80 != 0 { let c = n & 0x7F; guard (1...3).contains(c), let l = p.slice(i + 2, c) else { break }; n = l.reduce(0) { $0 << 8 | Int($1) }; h += c }
    guard let d = p.slice(i + h, n) else { break }
    out.append(Node(tag: UInt8(tag), data: d, start: i)); i += h + n
  }
  return out
}

enum TLS {
  /// Offers TLS 1.2 at most, where the certificate is not yet encrypted.
  static func hello() -> [UInt8] {
    let suites: [UInt8] = [0xC0, 0x2F, 0xC0, 0x30, 0xC0, 0x2B, 0xC0, 0x2C, 0xCC, 0xA8, 0xCC, 0xA9, 0xC0, 0x13, 0xC0, 0x14, 0xC0, 0x09, 0xC0, 0x0A, 0, 0x9C, 0, 0x9D, 0, 0x2F, 0, 0x35, 0, 0x0A]
    let ext: [UInt8] = [0, 0x0A, 0, 8, 0, 6, 0, 0x1D, 0, 0x17, 0, 0x18, 0, 0x0B, 0, 2, 1, 0, 0, 0x0D, 0, 16, 0, 14, 4, 3, 5, 3, 8, 4, 4, 1, 5, 1, 2, 1, 2, 3]
    var body: [UInt8] = [3, 3] + (0..<32).map { _ in UInt8.random(in: 0...255) } + [0, 0, UInt8(suites.count)] + suites + [1, 0]
    body += [UInt8(ext.count >> 8), UInt8(ext.count & 255)] + ext
    let hs: [UInt8] = [1, 0, UInt8(body.count >> 8), UInt8(body.count & 255)] + body
    return [22, 3, 1, UInt8(hs.count >> 8), UInt8(hs.count & 255)] + hs
  }
  /// The handshake messages so far, taken out of their records.
  static func handshake(_ raw: [UInt8]) -> [(Int, [UInt8])] {
    let p = Bytes(raw); var i = 0, flat: [UInt8] = [], out: [(Int, [UInt8])] = []
    while p.u8(i) == 22, let n = p.u16(i + 3), let d = p.slice(i + 5, n) { flat += d; i += 5 + n }
    let q = Bytes(flat); i = 0
    while let t = q.u8(i), let n = q.u24(i + 1), let d = q.slice(i + 4, n) { out.append((t, d)); i += 4 + n }
    return out
  }
  static func certificate(_ raw: [UInt8]) -> [UInt8]? {
    guard let c = handshake(raw).first(where: { $0.0 == 11 })?.1 else { return nil }
    let p = Bytes(c); return p.u24(3).flatMap { p.slice(6, $0) }
  }
  static func facts(_ raw: [UInt8], section: String) -> Facts {
    var f = Facts()
    if Bytes(raw).u8(0) == 21 { f.add(section, "Encryption", "TLS, newer than 1.2 only or refused"); return f }
    if let h = handshake(raw).first(where: { $0.0 == 2 })?.1, let v = Bytes(h).u16(0) { f.add(section, "Encryption", [0x303: "TLS 1.2", 0x302: "TLS 1.1, outdated", 0x301: "TLS 1.0, outdated", 0x300: "SSL 3, broken"][v] ?? "TLS") }
    guard let der = certificate(raw), let cert = DER(der).first?.kids.first?.kids else { return f }
    var k = cert; if k.first?.tag == 0xA0 { k.removeFirst() }
    guard k.count > 5 else { return f }
    f.add(section, "Certificate number", hex(Array(k[0].data.prefix(24)), ":"))
    f.add(section, "Issued by", name(k[2])); f.add(section, "Issued to", name(k[4]))
    let t = k[3].kids; if t.count > 1 { f.add(section, "Valid from", date(t[0])); f.add(section, "Valid until", date(t[1])) }
    if k[2].data == k[4].data { f.add(section, "Signed by", "itself") }
    for e in k.last(where: { $0.tag == 0xA3 })?.kids.first?.kids ?? [] {
      let x = e.kids; guard x.first?.data == [0x55, 0x1D, 0x11], let v = x.last, v.tag == 4 else { continue }
      f.add(section, "Valid for", (DER(v.data).first?.kids ?? []).prefix(20).compactMap { $0.tag == 0x82 ? text($0.data) : $0.tag == 0x87 && $0.data.count == 4 ? $0.data.map { String($0) }.joined(separator: ".") : nil }.joined(separator: ", "))
    }
    return f
  }
  static func name(_ n: Node) -> String {
    let what: [[UInt8]: String] = [[0x55, 4, 3]: "", [0x55, 4, 10]: "", [0x55, 4, 11]: ""]
    return n.kids.prefix(20).flatMap { $0.kids }.compactMap { a in let k = a.kids; guard k.count > 1, what[k[0].data] != nil else { return nil }; return text(k[1].data) }.joined(separator: ", ")
  }
  static func date(_ n: Node) -> String {
    let s = text(n.data); guard s.utf8.count >= 12, s.utf8.allSatisfy({ $0 < 128 }) else { return "" }
    let long = n.tag == 0x18, y = String(s.prefix(long ? 4 : 2)), r = Array(s.dropFirst(long ? 4 : 2))
    return (long ? y : (Int(y) ?? 0) < 50 ? "20" + y : "19" + y) + "-" + String(r[0...1]) + "-" + String(r[2...3])
  }
}

enum SMB {
  static let negotiate: [UInt8] = frame(header(0, 0) + [36, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0] + [UInt8](repeating: 0x53, count: 16) + [UInt8](repeating: 0, count: 8) + [0x02, 0x02, 0x10, 0x02])
  /// The first step of signing in, with nobody's name. The answer says what the machine is; the second step is never taken.
  static let setup: [UInt8] = {
    let ntlm: [UInt8] = Array("NTLMSSP".utf8) + [0, 1, 0, 0, 0, 0x05, 0x02, 0x08, 0xA0] + [UInt8](repeating: 0, count: 16)
    let spnego: [UInt8] = [0x60, 0x40, 6, 6, 0x2B, 6, 1, 5, 5, 2, 0xA0, 0x36, 0x30, 0x34, 0xA0, 0x0E, 0x30, 0x0C, 6, 0x0A, 0x2B, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 0x0A, 0xA2, 0x22, 4, 0x20] + ntlm
    return frame(header(1, 1) + [25, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0, UInt8(spnego.count), 0] + [UInt8](repeating: 0, count: 8) + spnego)
  }()
  static func header(_ cmd: UInt8, _ id: UInt8) -> [UInt8] { [0xFE, 0x53, 0x4D, 0x42, 64, 0, 0, 0, 0, 0, 0, 0, cmd, 0, 1, 0] + [UInt8](repeating: 0, count: 8) + [id] + [UInt8](repeating: 0, count: 39) }
  static func frame(_ b: [UInt8]) -> [UInt8] { [0, 0, UInt8(b.count >> 8), UInt8(b.count & 255)] + b }
  static func version(_ raw: [UInt8]) -> Facts {
    var f = Facts(); let p = Bytes(raw)
    guard p.slice(4, 4) == [0xFE, 0x53, 0x4D, 0x42], let mode = p.le16(70) else { return f }
    f.add("File sharing", "Signing", mode & 2 != 0 ? "required" : "not required")
    return f
  }
  static func facts(_ raw: [UInt8]) -> Facts {
    var f = Facts(); let sig = Array("NTLMSSP".utf8) + [0]
    guard raw.count > 64, let at = (0..<(raw.count - 8)).first(where: { Array(raw[$0..<($0 + 8)]) == sig }) else { return f }
    let p = Bytes(Array(raw[at...]))
    guard p.le32(8) == 2 else { return f }
    if let a = p.u8(48), let b = p.u8(49), let n = p.le16(50), a > 0 { f.add("File sharing", "System", "Windows \(a).\(b), build \(n), or something that acts like it") }
    guard let len = p.le16(40), let off = p.le32(44), let info = p.slice(off, len) else { return f }
    let q = Bytes(info); var i = 0
    while let id = q.le16(i), id != 0, let n = q.le16(i + 2), let v = q.slice(i + 4, n) {
      if let l = [1: "Name", 2: "Domain", 3: "Full name", 4: "Domain name", 5: "Forest"][id] { f.add("File sharing", l, String(decoding: stride(from: 0, to: v.count - v.count % 2, by: 2).map { UInt16(v[$0]) | UInt16(v[$0 + 1]) << 8 }, as: UTF16.self)) }
      i += 4 + n
    }
    return f
  }
}

enum IPP {
  static func query(_ host: String) -> [UInt8] {
    func attr(_ tag: UInt8, _ k: String, _ v: String) -> [UInt8] { [tag, 0, UInt8(k.utf8.count)] + Array(k.utf8) + [0, UInt8(v.utf8.count)] + Array(v.utf8) }
    let b: [UInt8] = [2, 0, 0, 0x0B, 0, 0, 0, 1, 1] + attr(0x47, "attributes-charset", "utf-8") + attr(0x48, "attributes-natural-language", "en") + attr(0x45, "printer-uri", "ipp://\(host)/ipp/print") + [3]
    return Array("POST /ipp/print HTTP/1.1\r\nHost: \(host):631\r\nUser-Agent: SiemLess\r\nContent-Type: application/ipp\r\nContent-Length: \(b.count)\r\nConnection: close\r\n\r\n".utf8) + b
  }
  static let wanted = ["printer-make-and-model": "Model", "printer-name": "Name", "printer-dns-sd-name": "Name", "printer-location": "Place", "printer-info": "Description", "printer-firmware-string-version": "Version", "printer-state-reasons": "State", "printer-up-time": "Seconds running", "printer-uuid": "Identifier", "printer-device-id": "Device", "marker-names": "Supply", "marker-levels": "Supply level (%)", "printer-more-info": "Page"]
  static func facts(_ raw: [UInt8]) -> Facts {
    var f = Facts(); let p = Bytes(HTTP.body(raw)); var i = 8, key = ""
    while let tag = p.u8(i), f.all.count < 60 {
      if tag < 0x10 { if tag == 3 { break }; i += 1; continue }
      guard let kn = p.u16(i + 1), let k = p.slice(i + 3, kn), let vn = p.u16(i + 3 + kn), let v = p.slice(i + 5 + kn, vn) else { break }
      if kn > 0 { key = text(k) }
      if let l = wanted[key] { f.add("Printer", l, (tag == 0x21 || tag == 0x23) && vn == 4 ? String(Bytes(v).u16(0)! << 16 | Bytes(v).u16(2)!) : text(v)) }
      i += 5 + kn + vn
    }
    return f
  }
}

enum JSONFacts {
  /// Names and versions from a small JSON or property list document, whatever its shape.
  static let wanted: [(String, String)] = [("name", "Name"), ("friendlyName", "Name"), ("ssid", "Wi-Fi"), ("build_version", "Version"), ("model", "Model"), ("model_name", "Model"), ("modelName", "Model"), ("manufacturer", "Maker"), ("mac_address", "MAC"), ("deviceID", "MAC"), ("macAddress", "MAC"), ("bridgeid", "Identifier"), ("swversion", "Version"), ("apiversion", "API version"), ("sourceVersion", "Version"), ("osBuildVersion", "System"), ("uptime", "Seconds running"), ("locale", "Language"), ("timezone", "Time zone"), ("modelid", "Model"), ("version", "Version"), ("fw", "Version"), ("type", "Type"), ("gen", "Generation"), ("mac", "MAC"), ("id", "Identifier"), ("app", "Product")]
  static func facts(_ body: [UInt8], section: String) -> Facts {
    var f = Facts(); let d = Data(body)
    guard body.count < 262144, deep(body) < 60, let any = (try? JSONSerialization.jsonObject(with: d)) ?? (body.starts(with: Array("bplist00".utf8)) ? try? PropertyListSerialization.propertyList(from: d, options: [], format: nil) : nil), let o = any as? [String: Any] else { return f }
    for (k, l) in wanted { if let s = o[k] as? String { f.add(section, l, s) } else if let n = o[k] as? NSNumber { f.add(section, l, n.stringValue) } }
    return f
  }
  private static func deep(_ b: [UInt8]) -> Int { var d = 0, m = 0; for c in b { if c == 0x7B || c == 0x5B { d += 1; m = max(m, d) } else if c == 0x7D || c == 0x5D { d -= 1 } }; return m }
}
