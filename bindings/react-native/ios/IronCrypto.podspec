# UNBUILT, UNTESTED: no CocoaPods or Xcode run has consumed this file.
require 'json'

package = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'IronCrypto'
  s.version        = package['version']
  s.summary        = 'IronCrypto ML-DSA-87 and ECDSA P-384 signatures for React Native'
  s.license        = { :type => 'AGPL-3.0-or-later' }
  s.author         = 'Nervosys'
  s.homepage       = 'https://github.com/nervosys/IronCrypto'
  s.platforms      = { :ios => '15.1' }
  s.swift_version  = '5.9'
  s.source         = { :git => 'https://github.com/nervosys/IronCrypto.git' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.source_files = 'IronCryptoModule.swift'
  # Built by ../scripts/build-ios.sh from crates/ic-ffi: the device and
  # simulator static libraries, with the header and module map.
  s.vendored_frameworks = 'IronCryptoFFI.xcframework'
end
