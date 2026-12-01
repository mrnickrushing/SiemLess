Pod::Spec.new do |s|
  s.name           = 'LanScan'
  s.version        = '1.0.0'
  s.summary        = 'Scans the Wi-Fi network the phone is on'
  s.description    = s.summary
  s.license        = 'Proprietary'
  s.author         = 'SiemLess'
  s.homepage       = 'https://github.com/mrnickrushing/SiemLess'
  s.platforms      = { :ios => '16.4' }
  s.swift_version  = '5.9'
  s.source         = { git: 'https://github.com/mrnickrushing/SiemLess.git' }
  s.static_framework = true
  s.dependency 'ExpoModulesCore'
  s.frameworks     = 'Network', 'NetworkExtension'
  s.source_files   = '*.swift'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'SWIFT_COMPILATION_MODE' => 'wholemodule' }
end
