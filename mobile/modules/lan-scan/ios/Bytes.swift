import Foundation

/// Reads bytes that came from a network: every access is checked, because an index out of range would end the app.
struct Bytes {
  let b: [UInt8]
  init(_ b: [UInt8]) { self.b = b }
  var count: Int { b.count }
  func u8(_ i: Int) -> Int? { i >= 0 && i < b.count ? Int(b[i]) : nil }
  func u16(_ i: Int) -> Int? { guard let h = u8(i), let l = u8(i + 1) else { return nil }; return h << 8 | l }
  func u24(_ i: Int) -> Int? { guard let h = u8(i), let l = u16(i + 1) else { return nil }; return h << 16 | l }
  func le16(_ i: Int) -> Int? { guard let l = u8(i), let h = u8(i + 1) else { return nil }; return h << 8 | l }
  func le32(_ i: Int) -> Int? { guard let l = le16(i), let h = le16(i + 2) else { return nil }; return h << 16 | l }
  func slice(_ i: Int, _ n: Int) -> [UInt8]? { i >= 0 && n >= 0 && n <= b.count && i <= b.count - n ? Array(b[i..<(i + n)]) : nil }
}

/// One printable line.
func clean(_ s: String, _ limit: Int = 300) -> String {
  var out = "", space = false
  for c in s.unicodeScalars {
    if out.count >= limit { break }
    switch c.properties.generalCategory {
    case .control, .format, .surrogate, .privateUse, .unassigned, .lineSeparator, .paragraphSeparator, .spaceSeparator: space = !out.isEmpty
    default: if space { out += " "; space = false }; out.unicodeScalars.append(c)
    }
  }
  return out
}
func text(_ b: [UInt8]) -> String { String(decoding: b, as: UTF8.self) }
func hex(_ b: [UInt8], _ sep: String = "") -> String { b.map { let h = String($0, radix: 16); return h.count < 2 ? "0" + h : h }.joined(separator: sep) }

/// What a device said about itself. The labels Name, Maker, Model, System, Version, Serial and MAC are the ones the app sums up.
struct Fact: Equatable { let section: String, label: String, value: String }
struct Facts {
  private(set) var all: [Fact] = []
  mutating func add(_ section: String, _ label: String, _ value: String?) {
    guard let value else { return }
    let f = Fact(section: section, label: clean(label, 60), value: clean(value))
    if !f.value.isEmpty, !f.label.isEmpty, all.count < 400, !all.contains(f) { all.append(f) }
  }
  mutating func add(_ other: Facts) { for f in other.all { add(f.section, f.label, f.value) } }
}

/// An address that may be scanned, and arithmetic on it.
struct Subnet: Equatable {
  let interface: String, address: UInt32, prefix: Int
  static let widest = 22
  var mask: UInt32 { prefix == 0 ? 0 : ~UInt32(0) << UInt32(32 - prefix) }
  var network: UInt32 { address & mask }
  /// Private, and no larger than what is sensible to ask address by address: the part of a larger one that this device is in.
  init?(interface: String, address: UInt32, prefix: Int) {
    let privately = address >> 24 == 10 || address >> 20 == 0xAC1 || address >> 16 == 0xC0A8
    guard privately, (1...32).contains(prefix) else { return nil }
    let p = max(prefix, Subnet.widest)
    self.interface = interface; self.address = address; self.prefix = p
  }
  var hosts: [UInt32] {
    let size = UInt32(1) << UInt32(32 - prefix)
    return size <= 2 ? [] : (1..<(size - 1)).map { network + $0 }
  }
  func has(_ ip: UInt32) -> Bool { ip & mask == network && ip != network && ip != network | ~mask }
  var cidr: String { ipText(network) + "/\(prefix)" }
}
func ipText(_ a: UInt32) -> String { "\(a >> 24).\(a >> 16 & 255).\(a >> 8 & 255).\(a & 255)" }
func ipValue(_ s: String) -> UInt32? {
  let p = s.split(separator: ".", omittingEmptySubsequences: false)
  guard p.count == 4 else { return nil }
  var v: UInt32 = 0
  for x in p {
    guard (1...3).contains(x.count), x.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }), let n = UInt32(x), n < 256 else { return nil }
    v = v << 8 | n
  }
  return v
}
